/*
Copyright 2020-2026 Vector 35 Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

#include <algorithm>
#include <chrono>
#include <thread>
#include <utility>
#include <filesystem>
#include "base/assertions.h"
#include "lowlevelilinstruction.h"
#include "mediumlevelilinstruction.h"
#include "highlevelilinstruction.h"
#include "debuggerexceptions.h"
#include "debuggerstate.h"
#include "debugadapter.h"
#include "debuggercontroller.h"

using namespace BinaryNinja;
using namespace std;
using namespace BinaryNinjaDebugger;


namespace
{
	// A watchpoint is not hit by executing the instruction at its address
	bool IsExecutionBreakpoint(const BreakpointEntry& bp)
	{
		return !bp.IsHardware() || bp.type == HardwareExecuteBreakpoint;
	}
}

DebuggerRegisters::DebuggerRegisters(DebuggerState* state) : m_state(state)
{
	MarkDirty();
}


void DebuggerRegisters::MarkDirty()
{
	std::unique_lock lock(m_registersMutex);
	m_dirty = true;
	m_registerCache.clear();
}


void DebuggerRegisters::Update()
{
	DebugAdapter* adapter = m_state->GetAdapter();
	if (!adapter)
		return;

	if (!m_state->IsConnected())
		return;

	std::unique_lock lock(m_registersMutex);
	{
		std::lock_guard adapterLock(m_state->AdapterAccessMutex());
		m_registerCache = adapter->ReadAllRegisters();
	}
	m_dirty = false;
}


intx::uint512 DebuggerRegisters::GetRegisterValue(const std::string& name)
{
	auto cachedRegs = GetCachedRegisters();

	auto iter = cachedRegs.find(name);
	if (iter == cachedRegs.end())
		return 0x0;

	return iter->second.m_value;
}


bool DebuggerRegisters::SetRegisterValue(const std::string& name, intx::uint512 value)
{
	DebugAdapter* adapter = m_state->GetAdapter();
	if (!adapter)
		return false;

	auto cachedRegs = GetCachedRegisters();

	auto iter = cachedRegs.find(name);
	if (iter == cachedRegs.end())
		return false;

	bool ok;
	{
		std::lock_guard adapterLock(m_state->AdapterAccessMutex());
		ok = adapter->WriteRegister(name, value);
	}
	if (!ok)
		return false;

	// Because some registers are correlated, changing the value of one register could invalidate the value of other
	// registers as well.
	MarkDirty();

	m_state->GetController()->NotifyEvent(RegisterChangedEvent);
	return true;
}


std::vector<DebugRegister> DebuggerRegisters::GetAllRegisters()
{
	auto cachedRegs = GetCachedRegisters();

	std::vector<DebugRegister> result {};
	for (auto& [reg_name, reg] : cachedRegs)
		result.push_back(reg);

	std::sort(result.begin(), result.end(), [](const DebugRegister& lhs, const DebugRegister& rhs) {
		return lhs.m_registerIndex < rhs.m_registerIndex;
	});

	// TODO: maybe we should not hold a m_state at all; instead we just hold a m_controller
	auto controller = m_state->GetController();
	if (!controller->GetState()->IsConnected())
		return result;

	std::map<intx::uint512, std::string> regHints;
	for (auto& reg : result)
	{
		auto it = regHints.find(reg.m_value);
		if (it != regHints.end())
        {
            reg.m_hint = it->second;
        }
		else
        {
			// TODO: create a new GetRegisterHint method that calls GetAddressInformation
            const std::string hint = controller->GetAddressInformation(reg.m_value);
            regHints[reg.m_value] = hint;
            reg.m_hint = hint;
        }
	}

	return result;
}


std::unordered_map<std::string, DebugRegister> DebuggerRegisters::GetCachedRegisters()
{
	std::unique_lock lock(m_registersMutex);

	if (IsDirty())
		Update();

	return m_registerCache;
}


DebuggerThreads::DebuggerThreads(DebuggerState* state) : m_state(state)
{
	MarkDirty();
}


void DebuggerThreads::MarkDirty()
{
	std::unique_lock lock(m_threadsMutex);

	m_dirty = true;
	// clearing these here corrupts thread state updating in ::Update() below
	// m_threads.clear();
	// m_frames.clear();
	// TODO: consider also caching the last active thread
}


void DebuggerThreads::SymbolizeFrames(std::vector<DebugFrame>& frames)
{
	if (!m_state || !m_state->GetController())
		return;

	auto data = m_state->GetController()->GetData();
	if (!data)
		return;

	for (DebugFrame& frame: frames)
	{
		// Try to find a better symbol than the one provided by the debugger backend
		auto funcs = data->GetAnalysisFunctionsContainingAddress(frame.m_pc);
		if (!funcs.empty())
		{
			auto func = funcs[0];
			if (!func)
				continue;

			if (func->GetStart() != frame.m_functionStart)
			{
				// Found a better function start from the analysis, use it
				frame.m_functionStart = func->GetStart();
				auto symbol = func->GetSymbol();
				if (symbol)
					frame.m_functionName = symbol->GetShortName();
				else
					frame.m_functionName = fmt::format("sub_{:x}", func->GetStart());
			}
			else
			{
				std::string symName;
				auto symbol = func->GetSymbol();
				if (symbol)
					symName = symbol->GetShortName();

				auto defaultName = fmt::format("sub_{:x}", func->GetStart());
				if (frame.m_functionName.empty())
				{
					if (!symName.empty())
						frame.m_functionName = symName;
					else
						frame.m_functionName = defaultName;
				}
				else
				{
					if ((!symName.empty()) && symName != defaultName)
						frame.m_functionName = symName;
				}
			}
			continue;
		}
	}
}


void DebuggerThreads::Update()
{
	if (!m_state)
		return;

	if (!m_state->IsConnected())
		return;

	DebugAdapter* adapter = m_state->GetAdapter();
	if (!adapter)
		return;

	std::unique_lock lock(m_threadsMutex);

	// Read raw thread/frame data from the adapter under the adapter-access lock, then
	// RELEASE it before symbolizing. SymbolizeFrames calls into BN core
	// (GetAnalysisFunctionsContainingAddress), which takes BN's analysis lock -- and BN
	// core, under that lock, calls back into the debugger's ReadMemory (which wants the
	// adapter lock) from its file-accessor read callback. Holding the adapter lock across
	// SymbolizeFrames inverts that order and deadlocks. Never hold the adapter lock across
	// a call into BN core.
	std::vector<DebugThread> newThreads;
	std::map<uint32_t, std::vector<DebugFrame>> newFrames;
	{
		std::lock_guard adapterLock(m_state->AdapterAccessMutex());
		newThreads = adapter->GetThreadList();
		for (auto& thread : newThreads)
			newFrames[thread.m_tid] = adapter->GetFramesOfThread(thread.m_tid);
	}

	m_frames.clear();
	for (auto thread = newThreads.begin(); thread != newThreads.end(); thread++)
	{
		auto& frames = newFrames[thread->m_tid];
		SymbolizeFrames(frames);
		m_frames[thread->m_tid] = frames;

		// update thread states in new thread list
		auto oldThread = std::find_if(m_threads.begin(), m_threads.end(), [&](DebugThread const& t) {
			return t.m_tid == thread->m_tid;
		});

		if (oldThread != m_threads.end() && thread->m_isFrozen != oldThread->m_isFrozen)
			thread->m_isFrozen = oldThread->m_isFrozen;
	}

	m_threads.clear();
	m_threads = newThreads;

	m_dirty = false;
}


DebugThread DebuggerThreads::GetActiveThread() const
{
	if (!m_state)
		return DebugThread {};

	if (!m_state->IsConnected())
		return DebugThread {};

	DebugAdapter* adapter = m_state->GetAdapter();
	if (!adapter)
		return DebugThread {};

	return adapter->GetActiveThread();
}


bool DebuggerThreads::SetActiveThread(const DebugThread& thread)
{
	if (!m_state)
		return false;

	if (!m_state->IsConnected())
		return false;

	DebugAdapter* adapter = m_state->GetAdapter();
	if (!adapter)
		return false;

	return adapter->SetActiveThread(thread);
}


std::vector<DebugThread> DebuggerThreads::GetAllThreads()
{
	std::unique_lock lock(m_threadsMutex);

	if (IsDirty())
		Update();
	return m_threads;
}


std::map<uint32_t, std::vector<DebugFrame>> DebuggerThreads::GetAllFrames()
{
	std::unique_lock lock(m_threadsMutex);

	if (IsDirty())
		Update();
	return m_frames;
}


std::vector<DebugFrame> DebuggerThreads::GetFramesOfThread(uint32_t tid)
{
	auto frame = GetAllFrames();

	auto iter = frame.find(tid);
	if (iter != frame.end())
		return iter->second;

	return {};
}


bool DebuggerThreads::SuspendThread(std::uint32_t tid)
{
	if (!m_state)
		return false;

	DebugAdapter* adapter = m_state->GetAdapter();
	if (!adapter)
		return false;

	std::unique_lock lock(m_threadsMutex);

	auto thread = std::find_if(m_threads.begin(), m_threads.end(), [&](DebugThread const& t) {
		return t.m_tid == tid;
	});

	if (thread == m_threads.end())
		return false;


	if (thread->m_isFrozen)
		return true;

	auto result = adapter->SuspendThread(tid);
	if (!result)
		return false;

	thread->m_isFrozen = true;

	return true;
}

bool DebuggerThreads::ResumeThread(std::uint32_t tid)
{
	if (!m_state)
		return false;

	DebugAdapter* adapter = m_state->GetAdapter();
	if (!adapter)
		return false;

	std::unique_lock lock(m_threadsMutex);

	auto thread = std::find_if(m_threads.begin(), m_threads.end(), [&](DebugThread const& t) {
		return t.m_tid == tid;
	});

	if (thread == m_threads.end())
		return false;

	if (!thread->m_isFrozen)
		return true;

	auto result = adapter->ResumeThread(tid);
	if (!result)
		return false;

	thread->m_isFrozen = false;

	return true;
}

DebuggerModules::DebuggerModules(DebuggerState* state) : m_state(state)
{
	MarkDirty();
}


void DebuggerModules::MarkDirty()
{
	std::unique_lock lock(m_modulesMutex);
	m_dirty = true;
	m_modules.clear();
}


void DebuggerModules::Update()
{
	DebugAdapter* adapter = m_state->GetAdapter();
	if (!adapter)
		return;

	if (!m_state->IsConnected())
		return;

	std::unique_lock lock(m_modulesMutex);
	{
		std::lock_guard adapterLock(m_state->AdapterAccessMutex());
		m_modules = adapter->GetModuleList();
	}
	m_dirty = false;
}


bool DebuggerModules::GetModuleBase(const std::string& name, uint64_t& address)
{
	if (name.empty())
		return false;

	for (const DebugModule& module : GetAllModules())
	{
		if (module.IsSameBaseModule(name))
		{
			address = module.m_address;
			return true;
		}
	}
	return false;
}


DebugModule DebuggerModules::GetModuleByName(const std::string& name)
{
	for (const DebugModule& module : GetAllModules())
	{
		if (module.IsSameBaseModule(name))
			return module;
	}
	return DebugModule();
}


DebugModule DebuggerModules::GetModuleForAddress(uint64_t remoteAddress)
{
	// lldb does not properly return the size of a module, so we have to find the nearest module base that is smaller
	// than the remoteAddress
	uint64_t closestAddress = 0;
	DebugModule result {};

	for (const DebugModule& module : GetAllModules())
	{
		// This is slighlty different from the Python implementation, which finds the largest module start that is
		// smaller than the remoteAddress.
		// if ((module.m_address <= remoteAddress) && (remoteAddress < module.m_address + module.m_size))
		//	return module;
		if ((module.m_address <= remoteAddress) && (module.m_address > closestAddress))
		{
			closestAddress = module.m_address;
			result = module;
		}
	}

	return result;
}


ModuleNameAndOffset DebuggerModules::AbsoluteAddressToRelative(uint64_t absoluteAddress)
{
	DebugModule module = GetModuleForAddress(absoluteAddress);
	uint64_t relativeAddress;

	if (module.m_name != "")
	{
		relativeAddress = absoluteAddress - module.m_address;
	}
	else
	{
		relativeAddress = absoluteAddress;
	}

	return ModuleNameAndOffset(module.m_name, relativeAddress);
}


uint64_t DebuggerModules::RelativeAddressToAbsolute(const ModuleNameAndOffset& relativeAddress)
{
	if (!relativeAddress.module.empty())
	{
		const std::vector<DebugModule> modules = GetAllModules();
		// A unique short name selects one load instance of a library that is mapped more than once
		// (for example through dlmopen). Only then fall back to the first module sharing the base name.
		for (const DebugModule& module : modules)
		{
			if (!module.m_short_name.empty() && module.m_short_name == relativeAddress.module)
				return module.m_address + relativeAddress.offset;
		}
		for (const DebugModule& module : modules)
		{
			if (module.IsSameBaseModule(relativeAddress.module))
			{
				return module.m_address + relativeAddress.offset;
			}
		}
		if (DebugModule::IsSameBaseModule(m_state->GetController()->GetData()->GetFile()->GetOriginalFilename(),
										  relativeAddress.module))
		{
			return m_state->GetController()->GetViewFileSegmentsStart() + relativeAddress.offset;
		}
	}

	return relativeAddress.offset;
}


std::vector<DebugModule> DebuggerModules::GetAllModules()
{
	std::unique_lock lock(m_modulesMutex);

	if (IsDirty())
		Update();

	return m_modules;
}


DebuggerMemoryMap::DebuggerMemoryMap(DebuggerState* state) : m_state(state)
{
	MarkDirty();
}


void DebuggerMemoryMap::MarkDirty()
{
	std::unique_lock lock(m_regionsMutex);
	m_dirty = true;
	m_regions.clear();
}


void DebuggerMemoryMap::Update()
{
	DebugAdapter* adapter = m_state->GetAdapter();
	if (!adapter)
		return;

	if (!m_state->IsConnected())
		return;

	std::unique_lock lock(m_regionsMutex);
	{
		std::lock_guard adapterLock(m_state->AdapterAccessMutex());
		m_regions = adapter->GetMemoryMap();
	}
	m_dirty = false;
}


std::vector<DebugMemoryRegion> DebuggerMemoryMap::GetAllRegions()
{
	std::unique_lock lock(m_regionsMutex);

	if (IsDirty())
		Update();

	return m_regions;
}


DebugMemoryRegion DebuggerMemoryMap::GetRegionForAddress(uint64_t remoteAddress, bool& found)
{
	std::unique_lock lock(m_regionsMutex);

	if (IsDirty())
		Update();

	for (const DebugMemoryRegion& region : m_regions)
	{
		if (remoteAddress >= region.m_start && remoteAddress < region.m_start + region.m_size)
		{
			found = true;
			return region;
		}
	}

	found = false;
	return {};
}


DebuggerBreakpoints::DebuggerBreakpoints(DebuggerState* state, std::vector<ModuleNameAndOffset> initial) :
	m_state(state)
{
	for (const auto& addr : initial)
		m_breakpoints.push_back({addr, true, ""});
}


std::vector<BreakpointEntry>::iterator DebuggerBreakpoints::FindBreakpoint(
	const ModuleNameAndOffset& address, bool executionOnly)
{
	const bool resolve = m_state->GetAdapter() != nullptr;
	const uint64_t targetAbsolute = resolve ? m_state->GetModules()->RelativeAddressToAbsolute(address) : 0;
	for (auto it = m_breakpoints.begin(); it != m_breakpoints.end(); ++it)
	{
		if (executionOnly && !IsExecutionBreakpoint(*it))
			continue;

		if (resolve ? m_state->GetModules()->RelativeAddressToAbsolute(it->location) == targetAbsolute :
			it->location == address)
			return it;
	}
	return m_breakpoints.end();
}


std::vector<BreakpointEntry>::const_iterator DebuggerBreakpoints::FindBreakpoint(
	const ModuleNameAndOffset& address, bool executionOnly) const
{
	return const_cast<DebuggerBreakpoints*>(this)->FindBreakpoint(address, executionOnly);
}


std::vector<BreakpointEntry>::iterator DebuggerBreakpoints::FindExecutionBreakpoint(const ModuleNameAndOffset& address)
{
	auto it = FindBreakpoint(address, true);
	if (it != m_breakpoints.end())
		return it;

	if (FindBreakpoint(address) == m_breakpoints.end())
		LogWarn("There is no breakpoint at %s + 0x%" PRIx64, address.module.c_str(), address.offset);
	else
		LogWarn("A watchpoint cannot have a script or skip count");
	return m_breakpoints.end();
}


bool DebuggerBreakpoints::AddAbsolute(uint64_t remoteAddress)
{
	if (!m_state->GetAdapter())
		return false;

	bool result = false;
	if (m_state->IsConnected())
	{
		m_state->GetAdapter()->AddBreakpoint(remoteAddress);
		result = true;
	}

	ModuleNameAndOffset info = m_state->GetModules()->AbsoluteAddressToRelative(remoteAddress);
	if (!ContainsAbsolute(remoteAddress))
	{
		m_breakpoints.push_back({info, true, ""});
		SerializeMetadata();
	}
	else if (auto it = FindBreakpoint(info, true); it != m_breakpoints.end() && !it->enabled)
	{
		it->enabled = true;
		SerializeMetadata();
	}

	return result;
}


bool DebuggerBreakpoints::AddOffset(const ModuleNameAndOffset& address)
{
	if (!ContainsOffset(address))
	{
		m_breakpoints.push_back({address, true, ""});
		SerializeMetadata();

		if (m_state->GetAdapter() && m_state->IsConnected())
			m_state->GetAdapter()->AddBreakpoint(address);

		return true;
	}

	auto it = FindBreakpoint(address, true);
	if (!it->enabled)
	{
		it->enabled = true;
		SerializeMetadata();

		if (m_state->GetAdapter() && m_state->IsConnected())
			m_state->GetAdapter()->AddBreakpoint(it->location);
	}
	return false;
}


bool DebuggerBreakpoints::RemoveAbsolute(uint64_t remoteAddress)
{
	ModuleNameAndOffset info = m_state->GetModules()->AbsoluteAddressToRelative(remoteAddress);
	auto it = FindBreakpoint(info, true);
	if (it == m_breakpoints.end())
		return false;

	m_breakpoints.erase(it);
	SerializeMetadata();

	if (m_state->GetAdapter() && m_state->IsConnected())
		m_state->GetAdapter()->RemoveBreakpoint(remoteAddress);

	return true;
}


bool DebuggerBreakpoints::RemoveOffset(const ModuleNameAndOffset& address)
{
	auto it = FindBreakpoint(address, true);
	if (it == m_breakpoints.end())
		return false;

	ModuleNameAndOffset actualAddr = it->location;
	m_breakpoints.erase(it);
	SerializeMetadata();

	if (m_state->GetAdapter() && m_state->IsConnected())
	{
		uint64_t remoteAddress = m_state->GetModules()->RelativeAddressToAbsolute(actualAddr);
		m_state->GetAdapter()->RemoveBreakpoint(remoteAddress);
	}
	return true;
}


bool DebuggerBreakpoints::EnableAbsolute(uint64_t remoteAddress)
{
	ModuleNameAndOffset info = m_state->GetModules()->AbsoluteAddressToRelative(remoteAddress);
	return EnableOffset(info);
}


bool DebuggerBreakpoints::EnableOffset(const ModuleNameAndOffset& address)
{
	auto it = FindBreakpoint(address, true);
	if (it == m_breakpoints.end())
		return false;

	it->enabled = true;
	SerializeMetadata();

	if (m_state->GetAdapter() && m_state->IsConnected())
	{
		uint64_t remoteAddress = m_state->GetModules()->RelativeAddressToAbsolute(it->location);
		m_state->GetAdapter()->AddBreakpoint(remoteAddress);
	}
	return true;
}


bool DebuggerBreakpoints::DisableAbsolute(uint64_t remoteAddress)
{
	ModuleNameAndOffset info = m_state->GetModules()->AbsoluteAddressToRelative(remoteAddress);
	return DisableOffset(info);
}


bool DebuggerBreakpoints::DisableOffset(const ModuleNameAndOffset& address)
{
	auto it = FindBreakpoint(address, true);
	if (it == m_breakpoints.end())
		return false;

	it->enabled = false;
	SerializeMetadata();

	if (m_state->GetAdapter() && m_state->IsConnected())
	{
		uint64_t remoteAddress = m_state->GetModules()->RelativeAddressToAbsolute(it->location);
		m_state->GetAdapter()->RemoveBreakpoint(remoteAddress);
	}
	return true;
}


bool DebuggerBreakpoints::IsEnabledAbsolute(uint64_t address)
{
	ModuleNameAndOffset info = m_state->GetModules()->AbsoluteAddressToRelative(address);
	return IsEnabledOffset(info);
}


bool DebuggerBreakpoints::IsEnabledOffset(const ModuleNameAndOffset& address)
{
	auto it = FindBreakpoint(address, true);
	if (it == m_breakpoints.end())
		return true;  // Default to enabled if breakpoint not found

	return it->enabled;
}


bool DebuggerBreakpoints::ContainsOffset(const ModuleNameAndOffset& address)
{
	return FindBreakpoint(address, true) != m_breakpoints.end();
}


bool DebuggerBreakpoints::ContainsAbsolute(uint64_t address)
{
	if (!m_state->GetAdapter())
		return false;

	for (const auto& bp : m_breakpoints)
	{
		if (IsExecutionBreakpoint(bp) && m_state->GetModules()->RelativeAddressToAbsolute(bp.location) == address)
			return true;
	}
	return false;
}


bool DebuggerBreakpoints::SetConditionAbsolute(const uint64_t remoteAddress, const std::string& condition)
{
	const ModuleNameAndOffset info = m_state->GetModules()->AbsoluteAddressToRelative(remoteAddress);
	return SetConditionOffset(info, condition);
}


bool DebuggerBreakpoints::SetConditionOffset(const ModuleNameAndOffset& address, const std::string& condition)
{
	auto it = FindBreakpoint(address, true);
	if (it == m_breakpoints.end())
		return false;

	it->condition = condition;
	SerializeMetadata();
	return true;
}


std::string DebuggerBreakpoints::GetConditionAbsolute(const uint64_t address)
{
	for (const auto& bp : m_breakpoints)
	{
		if (m_state->GetModules()->RelativeAddressToAbsolute(bp.location) == address)
			return bp.condition;
	}
	return "";
}


std::string DebuggerBreakpoints::GetConditionOffset(const ModuleNameAndOffset& address)
{
	auto it = FindBreakpoint(address, true);
	return it != m_breakpoints.end() ? it->condition : "";
}


bool DebuggerBreakpoints::HasConditionAbsolute(const uint64_t address)
{
	for (const auto& bp : m_breakpoints)
	{
		if (m_state->GetModules()->RelativeAddressToAbsolute(bp.location) == address)
			return !bp.condition.empty();
	}
	return false;
}


bool DebuggerBreakpoints::HasConditionOffset(const ModuleNameAndOffset& address)
{
	auto it = FindBreakpoint(address, true);
	return it != m_breakpoints.end() && !it->condition.empty();
}


bool DebuggerBreakpoints::SetScriptPathAbsolute(const uint64_t remoteAddress, const std::string& scriptPath)
{
	const ModuleNameAndOffset info = m_state->GetModules()->AbsoluteAddressToRelative(remoteAddress);
	return SetScriptPathOffset(info, scriptPath);
}


bool DebuggerBreakpoints::SetScriptPathOffset(const ModuleNameAndOffset& address, const std::string& scriptPath)
{
	auto it = FindExecutionBreakpoint(address);
	if (it == m_breakpoints.end())
		return false;

	it->scriptPath = scriptPath;
	SerializeMetadata();
	return true;
}


std::string DebuggerBreakpoints::GetScriptPathAbsolute(const uint64_t address)
{
	return GetScriptPathOffset(m_state->GetModules()->AbsoluteAddressToRelative(address));
}


std::string DebuggerBreakpoints::GetScriptPathOffset(const ModuleNameAndOffset& address)
{
	auto it = FindBreakpoint(address, true);
	return it != m_breakpoints.end() ? it->scriptPath : "";
}


bool DebuggerBreakpoints::SetScriptInBackgroundAbsolute(const uint64_t remoteAddress, const bool background)
{
	const ModuleNameAndOffset info = m_state->GetModules()->AbsoluteAddressToRelative(remoteAddress);
	return SetScriptInBackgroundOffset(info, background);
}


bool DebuggerBreakpoints::SetScriptInBackgroundOffset(const ModuleNameAndOffset& address, const bool background)
{
	auto it = FindExecutionBreakpoint(address);
	if (it == m_breakpoints.end())
		return false;

	it->scriptInBackground = background;
	SerializeMetadata();
	return true;
}


bool DebuggerBreakpoints::GetScriptInBackgroundAbsolute(const uint64_t address)
{
	return GetScriptInBackgroundOffset(m_state->GetModules()->AbsoluteAddressToRelative(address));
}


bool DebuggerBreakpoints::GetScriptInBackgroundOffset(const ModuleNameAndOffset& address)
{
	auto it = FindBreakpoint(address, true);
	return it != m_breakpoints.end() && it->scriptInBackground;
}


bool DebuggerBreakpoints::SetSkipCountAbsolute(const uint64_t remoteAddress, const uint64_t skipCount)
{
	const ModuleNameAndOffset info = m_state->GetModules()->AbsoluteAddressToRelative(remoteAddress);
	return SetSkipCountOffset(info, skipCount);
}


bool DebuggerBreakpoints::SetSkipCountOffset(const ModuleNameAndOffset& address, const uint64_t skipCount)
{
	auto it = FindExecutionBreakpoint(address);
	if (it == m_breakpoints.end())
		return false;

	it->skipCount = skipCount;
	SerializeMetadata();
	return true;
}


uint64_t DebuggerBreakpoints::GetSkipCountAbsolute(const uint64_t address)
{
	return GetSkipCountOffset(m_state->GetModules()->AbsoluteAddressToRelative(address));
}


uint64_t DebuggerBreakpoints::GetSkipCountOffset(const ModuleNameAndOffset& address)
{
	auto it = FindBreakpoint(address, true);
	return it != m_breakpoints.end() ? it->skipCount : 0;
}


bool DebuggerBreakpoints::RecordHitAndCheckSkip(const uint64_t address)
{
	for (auto& bp : m_breakpoints)
	{
		if (!IsExecutionBreakpoint(bp))
			continue;
		if (m_state->GetModules()->RelativeAddressToAbsolute(bp.location) == address)
			return ++bp.hitCount <= bp.skipCount;
	}
	return false;
}


void DebuggerBreakpoints::ResetHitCounts()
{
	for (auto& bp : m_breakpoints)
		bp.hitCount = 0;
}


bool DebuggerBreakpoints::AddHardwareBreakpoint(uint64_t address, DebugBreakpointType type, size_t size)
{
	// TODO: ARCHITECTURAL ISSUE - This dual-path breakpoint system is problematic:
	// - Software breakpoints have AddBreakpoint(ModuleNameAndOffset) that works before adapter creation
	// - Hardware breakpoints only have AddHardwareBreakpoint(uint64_t) which requires absolute address
	// This creates API asymmetry and prevents adding hardware breakpoints before target launch.
	//
	// Future refactoring options:
	// 1. Add AddHardwareBreakpoint(ModuleNameAndOffset, type, size) overload for symmetry
	// 2. Create unified BreakpointLocation struct that can represent both relative and absolute addressing
	// 3. Merge AddBreakpoint and AddHardwareBreakpoint into single API with type parameter

	if (ContainsHardwareBreakpoint(address, type, size))
		return EnableHardwareBreakpoint(address, type, size);

	// If adapter is connected, try to add there first - only add to internal storage if successful
	if (m_state->GetAdapter() && m_state->IsConnected())
	{
		bool adapterResult = m_state->GetAdapter()->AddHardwareBreakpoint(address, type, size);
		if (!adapterResult)
			return false;  // Adapter failed, don't add to internal storage
	}

	// Add to internal storage (either adapter succeeded, or no adapter connected yet)
	// Convert absolute address to module+offset for ASLR-safe storage (like AddAbsolute does for software breakpoints)
	ModuleNameAndOffset info = m_state->GetModules()->AbsoluteAddressToRelative(address);
	BreakpointEntry bp;
	bp.location = info;
	bp.enabled = true;
	bp.type = type;
	bp.size = size;
	bp.address = address;
	bp.isRelative = true;
	m_breakpoints.push_back(bp);
	SerializeMetadata();

	return true;
}


bool DebuggerBreakpoints::RemoveHardwareBreakpoint(uint64_t address, DebugBreakpointType type, size_t size)
{
	// Find and remove from our list - need to handle both relative and absolute breakpoints
	for (auto iter = m_breakpoints.begin(); iter != m_breakpoints.end(); ++iter)
	{
		if (iter->IsHardware() && iter->type == type && iter->size == size)
		{
			bool matches = false;
			if (iter->isRelative)
			{
				// Convert module+offset to absolute address and compare
				uint64_t absolute = m_state->GetModules()->RelativeAddressToAbsolute(iter->location);
				matches = (absolute == address);
			}
			else
			{
				matches = (iter->address == address);
			}

			if (matches)
			{
				m_breakpoints.erase(iter);
				SerializeMetadata();
				break;
			}
		}
	}

	// Remove from the adapter if connected
	if (m_state->GetAdapter() && m_state->IsConnected())
	{
		return m_state->GetAdapter()->RemoveHardwareBreakpoint(address, type, size);
	}

	return true;
}


bool DebuggerBreakpoints::ContainsHardwareBreakpoint(uint64_t address, DebugBreakpointType type, size_t size)
{
	// Similar to ContainsAbsolute, we need to handle both relative and absolute hardware breakpoints
	// For relative hardware breakpoints, convert to absolute and compare
	for (const BreakpointEntry& breakpoint : m_breakpoints)
	{
		if (breakpoint.IsHardware() && breakpoint.type == type && breakpoint.size == size)
		{
			if (breakpoint.isRelative)
			{
				// Convert module+offset to absolute address and compare
				uint64_t absolute = m_state->GetModules()->RelativeAddressToAbsolute(breakpoint.location);
				if (absolute == address)
					return true;
			}
			else if (breakpoint.address == address)
			{
				return true;
			}
		}
	}
	return false;
}


bool DebuggerBreakpoints::EnableHardwareBreakpoint(uint64_t address, DebugBreakpointType type, size_t size)
{
	if (!ContainsHardwareBreakpoint(address, type, size))
		return false;

	// Find and enable the hardware breakpoint - need to handle both relative and absolute breakpoints
	for (auto& bp : m_breakpoints)
	{
		if (bp.IsHardware() && bp.type == type && bp.size == size)
		{
			bool matches = false;
			if (bp.isRelative)
			{
				uint64_t absolute = m_state->GetModules()->RelativeAddressToAbsolute(bp.location);
				matches = (absolute == address);
			}
			else
			{
				matches = (bp.address == address);
			}

			if (matches)
			{
				if (bp.enabled)
					return true;

				bp.enabled = true;
				break;
			}
		}
	}
	SerializeMetadata();

	// If connected, make sure the breakpoint is active in the target
	if (m_state->GetAdapter() && m_state->IsConnected())
	{
		return m_state->GetAdapter()->AddHardwareBreakpoint(address, type, size);
	}
	return true;
}


bool DebuggerBreakpoints::DisableHardwareBreakpoint(uint64_t address, DebugBreakpointType type, size_t size)
{
	if (!ContainsHardwareBreakpoint(address, type, size))
		return false;

	// Find and disable the hardware breakpoint - need to handle both relative and absolute breakpoints
	for (auto& bp : m_breakpoints)
	{
		if (bp.IsHardware() && bp.type == type && bp.size == size)
		{
			bool matches = false;
			if (bp.isRelative)
			{
				uint64_t absolute = m_state->GetModules()->RelativeAddressToAbsolute(bp.location);
				matches = (absolute == address);
			}
			else
			{
				matches = (bp.address == address);
			}

			if (matches)
			{
				bp.enabled = false;
				break;
			}
		}
	}
	SerializeMetadata();

	// If connected, remove the breakpoint from the target but keep it in our list
	if (m_state->GetAdapter() && m_state->IsConnected())
	{
		return m_state->GetAdapter()->RemoveHardwareBreakpoint(address, type, size);
	}
	return true;
}


// ========== Hardware Breakpoint Module+Offset Methods (ASLR-safe) ==========

bool DebuggerBreakpoints::AddHardwareBreakpoint(const ModuleNameAndOffset& location, DebugBreakpointType type, size_t size)
{
	if (ContainsHardwareBreakpoint(location, type, size))
		return EnableHardwareBreakpoint(location, type, size);

	// If adapter is connected, try to add there first - only add to internal storage if successful
	if (m_state->GetAdapter() && m_state->IsConnected())
	{
		bool adapterResult = m_state->GetAdapter()->AddHardwareBreakpoint(location, type, size);
		if (!adapterResult)
			return false;  // Adapter failed, don't add to internal storage
	}

	// Add to internal storage (either adapter succeeded, or no adapter connected yet)
	BreakpointEntry bp;
	bp.location = location;
	bp.enabled = true;
	bp.type = type;
	bp.size = size;
	bp.isRelative = true;
	m_breakpoints.push_back(bp);
	SerializeMetadata();

	return true;
}


bool DebuggerBreakpoints::RemoveHardwareBreakpoint(const ModuleNameAndOffset& location, DebugBreakpointType type, size_t size)
{
	// Remove from our list
	auto iter = std::find_if(m_breakpoints.begin(), m_breakpoints.end(), [&](const BreakpointEntry& bp) {
		return bp.IsHardware() && bp.location == location && bp.type == type && bp.size == size;
	});
	if (iter != m_breakpoints.end())
	{
		m_breakpoints.erase(iter);
		SerializeMetadata();
	}

	// Remove from the adapter if connected
	if (m_state->GetAdapter() && m_state->IsConnected())
	{
		// Call adapter with module+offset directly - adapter will handle resolution
		return m_state->GetAdapter()->RemoveHardwareBreakpoint(location, type, size);
	}

	return true;
}


bool DebuggerBreakpoints::ContainsHardwareBreakpoint(const ModuleNameAndOffset& location, DebugBreakpointType type, size_t size)
{
	return std::find_if(m_breakpoints.begin(), m_breakpoints.end(), [&](const BreakpointEntry& bp) {
		return bp.IsHardware() && bp.location == location && bp.type == type && bp.size == size;
	}) != m_breakpoints.end();
}


bool DebuggerBreakpoints::EnableHardwareBreakpoint(const ModuleNameAndOffset& location, DebugBreakpointType type, size_t size)
{
	if (!ContainsHardwareBreakpoint(location, type, size))
		return false;

	// Find and enable the hardware breakpoint
	auto iter = std::find_if(m_breakpoints.begin(), m_breakpoints.end(), [&](const BreakpointEntry& bp) {
		return bp.IsHardware() && bp.location == location && bp.type == type && bp.size == size;
	});
	if (iter != m_breakpoints.end())
	{
		if (iter->enabled)
			return true;

		iter->enabled = true;
	}
	SerializeMetadata();

	// If connected, make sure the breakpoint is active in the target
	if (m_state->GetAdapter() && m_state->IsConnected())
	{
		// Call adapter with module+offset directly - adapter will handle resolution
		return m_state->GetAdapter()->AddHardwareBreakpoint(location, type, size);
	}
	return true;
}


bool DebuggerBreakpoints::DisableHardwareBreakpoint(const ModuleNameAndOffset& location, DebugBreakpointType type, size_t size)
{
	if (!ContainsHardwareBreakpoint(location, type, size))
		return false;

	// Find and disable the hardware breakpoint
	auto iter = std::find_if(m_breakpoints.begin(), m_breakpoints.end(), [&](const BreakpointEntry& bp) {
		return bp.IsHardware() && bp.location == location && bp.type == type && bp.size == size;
	});
	if (iter != m_breakpoints.end())
	{
		iter->enabled = false;
	}
	SerializeMetadata();

	// If connected, remove the breakpoint from the target but keep it in our list
	if (m_state->GetAdapter() && m_state->IsConnected())
	{
		// Call adapter with module+offset directly - adapter will handle resolution
		return m_state->GetAdapter()->RemoveHardwareBreakpoint(location, type, size);
	}
	return true;
}


void DebuggerBreakpoints::SerializeMetadata()
{
	std::vector<Ref<Metadata>> breakpoints;
	for (const auto& bp : m_breakpoints)
	{
		std::map<std::string, Ref<Metadata>> info;
		info["module"] = new Metadata(bp.location.module);
		info["offset"] = new Metadata(bp.location.offset);
		info["enabled"] = new Metadata(bp.enabled);

		if (!bp.scriptPath.empty())
			info["scriptPath"] = new Metadata(bp.scriptPath);

		if (bp.scriptInBackground)
			info["scriptInBackground"] = new Metadata(true);

		if (bp.skipCount != 0)
			info["skipCount"] = new Metadata(bp.skipCount);

		if (!bp.condition.empty())
			info["condition"] = new Metadata(bp.condition);

		breakpoints.push_back(new Metadata(info));
	}
	m_state->GetController()->GetData()->StoreMetadata("debugger.breakpoints", new Metadata(breakpoints));
}


void DebuggerBreakpoints::UnserializedMetadata()
{
	Ref<Metadata> metadata = m_state->GetController()->GetData()->QueryMetadata("debugger.breakpoints");
	if (!metadata || !metadata->IsArray())
		return;

	m_breakpoints.clear();

	for (auto& element : metadata->GetArray())
	{
		if (!element || !element->IsKeyValueStore())
			continue;

		std::map<std::string, Ref<Metadata>> info = element->GetKeyValueStore();

		if (!(info["module"] && info["module"]->IsString()))
			continue;
		if (!(info["offset"] && info["offset"]->IsUnsignedInteger()))
			continue;

		BreakpointEntry bp;
		bp.location.module = info["module"]->GetString();
		bp.location.offset = info["offset"]->GetUnsignedInteger();
		bp.enabled = (info["enabled"] && info["enabled"]->IsBoolean()) ? info["enabled"]->GetBoolean() : true;
		bp.condition = (info["condition"] && info["condition"]->IsString()) ? info["condition"]->GetString() : "";
		bp.scriptPath = (info["scriptPath"] && info["scriptPath"]->IsString()) ? info["scriptPath"]->GetString() : "";
		if (info["scriptInBackground"] && info["scriptInBackground"]->IsBoolean())
			bp.scriptInBackground = info["scriptInBackground"]->GetBoolean();
		if (info["skipCount"] && info["skipCount"]->IsUnsignedInteger())
			bp.skipCount = info["skipCount"]->GetUnsignedInteger();

		m_breakpoints.push_back(bp);
	}
}


void DebuggerBreakpoints::Apply()
{
	if (!m_state->GetAdapter())
		return;

	for (const auto& bp : m_breakpoints)
	{
		// Only apply enabled breakpoints
		if (!bp.enabled)
			continue;

		if (bp.IsSoftware())
		{
			// Software breakpoints always use module+offset
			m_state->GetAdapter()->AddBreakpoint(bp.location);
		}
		else
		{
			// Hardware breakpoints can use either module+offset or absolute address
			if (bp.isRelative)
			{
				// Use module+offset - adapter will handle resolution
				m_state->GetAdapter()->AddHardwareBreakpoint(bp.location, bp.type, bp.size);
			}
			else
			{
				// Use absolute address
				m_state->GetAdapter()->AddHardwareBreakpoint(bp.address, bp.type, bp.size);
			}
		}
	}
}


DebuggerMemory::DebuggerMemory(DebuggerState* state) : m_state(state)
{
}


void DebuggerMemory::PrefillValueCache()
{
	std::unique_lock<std::recursive_mutex> memoryLock(m_memoryMutex);
	m_valueCachePrefilled.clear();

	if (!m_state->GetController())
		return;

	auto data = m_state->GetController()->GetData();
	if (!data)
		return;

	auto ranges = data->GetBackedAddressRanges();
	for (const auto& range: ranges)
	{
		// If the range is larger than 1G, do not cache its content
		if (range.end - range.start > 1024 * 1024 * 1024)
			continue;

		m_valueCachePrefilled[range.start] = {range.end, data->ReadBuffer(range.start, range.end - range.start)};
	}
}


void DebuggerMemory::OnRebased()
{
	std::unique_lock<std::recursive_mutex> memoryLock(m_memoryMutex);
	// If the debugger is not active, do nothing. The pre-filled cache is only generated when starting debugging
	if (!m_state->IsConnected())
		return;

	PrefillValueCache();
	for (auto it = m_valueCache.begin(); it != m_valueCache.end();)
	{
		if (it->second.source == BackingBinaryViewSource)
		{
			it = m_valueCache.erase(it);
		}
		else
		{
			++it;
		}
	}
}


void DebuggerMemory::MarkDirty()
{
	std::unique_lock<std::recursive_mutex> memoryLock(m_memoryMutex);
	if (!m_state->IsConnected())
	{
		// After the target exits, discard all the memory cache
		m_valueCache.clear();
		m_valueCachePrefilled.clear();
		return;
	}

	for (auto& it: m_valueCache)
	{
		switch (it.second.status)
		{
		case UpToDateStatus:
			it.second.status = OutOfDateStatus;
			break;
		case FailedToReadStatus:
			it.second.status = DefaultStatus;
			break;
		default:
			break;
		}
	}
}


DataBuffer DebuggerMemory::ReadAndCacheBlock(uint64_t address)
{
	if (!m_state->IsConnected())
		return {};

	// Look up the cached run (readable bytes or a hole marker) that covers `address`. Entries are keyed by their
	// start address and cover [key, key + length), so the covering entry is the greatest key <= address.
	auto covering = m_valueCache.upper_bound(address);
	if (covering != m_valueCache.begin())
	{
		--covering;
		auto& entry = covering->second;
		if (address < covering->first + entry.length)
		{
			uint64_t inner = address - covering->first;
			switch (entry.status)
			{
			case FailedToReadStatus:
				// A known-unreadable byte; the caller's readable prefix ends here.
				return {};
			case OutOfDateStatus:
				if (m_state->IsRunning())
				{
					// The cache is old but the target is running, return the old value
					if (entry.value.GetLength() > inner)
						return entry.value.GetSlice(inner, entry.value.GetLength() - inner);
					return {};
				}
				// The target is stopped; break out and try to read the new value
				break;
			case UpToDateStatus:
				// Cache is up-to-date, return the value from the requested address onward
				if (entry.value.GetLength() > inner)
					return entry.value.GetSlice(inner, entry.value.GetLength() - inner);
				return {};
			case DefaultStatus:
				// There is no useful information about the status, break out and try to read it
				break;
			}
		}
	}

	// Try to read the memory value from the backend
	if (!m_state->IsRunning())
	{
		// The cache is old and the target is stopped, try to update the cache value. We read up to CacheBlockSize
		// bytes starting *exactly* at `address` and do NOT round it down to a block boundary, so an unreadable region
		// before `address` is never touched. The backend may return fewer bytes than requested when the readable
		// region ends before CacheBlockSize bytes; that is a success, not a failure. See Vector35/debugger#725.
		DataBuffer buffer;
		{
			std::lock_guard adapterLock(m_state->AdapterAccessMutex());
			buffer = m_state->GetAdapter()->ReadMemory(address, CacheBlockSize);
		}
		BN_RELEASE_ASSERT(buffer.GetLength() <= CacheBlockSize);
		if (buffer.GetLength() > 0)
		{
			// Successfully read one or more bytes starting at `address`
			m_valueCache[address] = {buffer, buffer.GetLength(), UpToDateStatus, PausedTargetSource};
			return buffer;
		}

		// `address` itself is unreadable. Record the failure for this single byte only, so that a readable region
		// immediately following the hole is not shadowed by an over-broad failure marker.
		m_valueCache[address] = {{}, 1, FailedToReadStatus, NoSource};
		return {};
	}

	// If the target is running, we try to read the bytes from the original binary view
	auto iter = m_valueCachePrefilled.upper_bound(address);
	if (iter != m_valueCachePrefilled.begin())
	{
		--iter;
		if ((address >= iter->first) && (address < iter->second.first))
		{
			auto offset = address - iter->first;
			auto avail = iter->second.first - address;
			auto buffer = iter->second.second.GetSlice(offset, std::min<uint64_t>(CacheBlockSize, avail));
			// When the bytes are readable, we return it, but also mark it as out-of-date so that they can be
			// replaced as soon as the target stops
			if (buffer.GetLength() > 0)
			{
				m_valueCache[address] = {buffer, buffer.GetLength(), OutOfDateStatus, BackingBinaryViewSource};
				return buffer;
			}
		}
	}

	// Could not satisfy the read while the target is running; do not cache a failure, since the byte may become
	// readable once the target stops.
	return {};
}


DataBuffer DebuggerMemory::ReadMemory(uint64_t offset, size_t len)
{
	std::unique_lock<std::recursive_mutex> memoryLock(m_memoryMutex);

	DataBuffer result;

	// ProcessView implements read caching in a manner inspired by CPU cache: reads are cached in runs of up to
	// 256 bytes. Unlike a CPU cache we do NOT align reads down to a 256-byte boundary, because the bytes before
	// `offset` may be unreadable even when `offset` itself is readable (common during TTD, where readability is
	// tracked at byte granularity rather than page granularity). We therefore anchor each backend read at the
	// exact address we need and return the contiguous readable prefix starting at `offset`.
	uint64_t pos = offset;
	uint64_t end = offset + len;
	while (pos < end)
	{
		DataBuffer run = ReadAndCacheBlock(pos);
		if (run.GetLength() == 0)
			// `pos` is unreadable, so the contiguous readable region ends here
			break;

		uint64_t take = std::min<uint64_t>(run.GetLength(), end - pos);
		result.Append(run.GetSlice(0, take));
		pos += take;

		if (take < run.GetLength())
			// The run more than covered the rest of the request; we are done
			break;

		// Otherwise the run may have been cut short by a hole at `pos`; the next ReadAndCacheBlock(pos) will report it and
		// terminate the loop (also caching the hole marker for that byte).
	}
	BN_RELEASE_ASSERT(result.GetLength() <= len);
	return result;
}


bool DebuggerMemory::WriteMemory(std::uintptr_t address, const DataBuffer& buffer)
{
	std::unique_lock<std::recursive_mutex> memoryLock(m_memoryMutex);

	DebugAdapter* adapter = m_state->GetAdapter();
	if (!adapter)
		return false;

	{
		std::lock_guard adapterLock(m_state->AdapterAccessMutex());
		if (!adapter->WriteMemory(address, buffer))
			return false;
	}

	//	TODO: Assume any memory change invalidates memory cache (suboptimal, may not be necessary)
	MarkDirty();
	return true;
}


DebuggerState::DebuggerState(BinaryViewRef data, DebuggerController* controller) : m_controller(controller)
{
	INIT_DEBUGGER_API_OBJECT();

	m_adapter = nullptr;
	m_modules = new DebuggerModules(this);
	m_memoryMap = new DebuggerMemoryMap(this);
	m_registers = new DebuggerRegisters(this);
	m_threads = new DebuggerThreads(this);
	m_breakpoints = new DebuggerBreakpoints(this);
	m_breakpoints->UnserializedMetadata();
	m_memory = new DebuggerMemory(this);

	m_availableAdapters = DebugAdapterType::GetAvailableAdapters(data);
	m_adapterType = GetBestAdapter(data);
	SetConnectionStatus(DebugAdapterNotConnectedStatus);
}


DebuggerState::~DebuggerState()
{
	delete m_adapter;
	delete m_modules;
	delete m_memoryMap;
	delete m_registers;
	delete m_threads;
	delete m_breakpoints;
	delete m_memory;
}


std::string DebuggerState::GetBestAdapter(BinaryViewRef data)
{
	// TODO: A better way to deal with this is to have the adapters return a fitness score, and then we pick the highest
	// one from the list. Similar to what we do for the views.

	// Check whether there is no available adapter at all
	if (m_availableAdapters.size() == 0)
		return "";

	// Next check the saved adapter type
	auto metadata = data->QueryMetadata("debugger.adapter_type");
	if (metadata && metadata->IsString())
	{
		auto candidateAdapter = m_adapterType = metadata->GetString();
		if (std::find(m_availableAdapters.begin(), m_availableAdapters.end(), candidateAdapter)
			!= m_availableAdapters.end())
			return candidateAdapter;
	}

	auto bestAdapterForSystem = DebugAdapterType::GetBestAdapterForCurrentSystem(data);
	if (std::find(m_availableAdapters.begin(), m_availableAdapters.end(), bestAdapterForSystem)
		!= m_availableAdapters.end())
		return bestAdapterForSystem;

	return m_availableAdapters[0];
}


void DebuggerState::AddBreakpoint(uint64_t address)
{
	m_breakpoints->AddAbsolute(address);
}


void DebuggerState::AddBreakpoint(const ModuleNameAndOffset& address)
{
	m_breakpoints->AddOffset(address);
}


void DebuggerState::DeleteBreakpoint(uint64_t address)
{
	m_breakpoints->RemoveAbsolute(address);
}


void DebuggerState::DeleteBreakpoint(const ModuleNameAndOffset& address)
{
	m_breakpoints->RemoveOffset(address);
}


void DebuggerState::EnableBreakpoint(uint64_t address)
{
	m_breakpoints->EnableAbsolute(address);
}


void DebuggerState::EnableBreakpoint(const ModuleNameAndOffset& address)
{
	m_breakpoints->EnableOffset(address);
}


void DebuggerState::DisableBreakpoint(uint64_t address)
{
	m_breakpoints->DisableAbsolute(address);
}


void DebuggerState::DisableBreakpoint(const ModuleNameAndOffset& address)
{
	m_breakpoints->DisableOffset(address);
}


bool DebuggerState::AddHardwareBreakpoint(uint64_t address, DebugBreakpointType type, size_t size)
{
	return m_breakpoints->AddHardwareBreakpoint(address, type, size);
}


bool DebuggerState::RemoveHardwareBreakpoint(uint64_t address, DebugBreakpointType type, size_t size)
{
	return m_breakpoints->RemoveHardwareBreakpoint(address, type, size);
}


bool DebuggerState::EnableHardwareBreakpoint(uint64_t address, DebugBreakpointType type, size_t size)
{
	return m_breakpoints->EnableHardwareBreakpoint(address, type, size);
}


bool DebuggerState::DisableHardwareBreakpoint(uint64_t address, DebugBreakpointType type, size_t size)
{
	return m_breakpoints->DisableHardwareBreakpoint(address, type, size);
}


// Hardware breakpoint methods - module+offset (ASLR-safe)

bool DebuggerState::AddHardwareBreakpoint(const ModuleNameAndOffset& location, DebugBreakpointType type, size_t size)
{
	return m_breakpoints->AddHardwareBreakpoint(location, type, size);
}


bool DebuggerState::RemoveHardwareBreakpoint(const ModuleNameAndOffset& location, DebugBreakpointType type, size_t size)
{
	return m_breakpoints->RemoveHardwareBreakpoint(location, type, size);
}


bool DebuggerState::EnableHardwareBreakpoint(const ModuleNameAndOffset& location, DebugBreakpointType type, size_t size)
{
	return m_breakpoints->EnableHardwareBreakpoint(location, type, size);
}


bool DebuggerState::DisableHardwareBreakpoint(const ModuleNameAndOffset& location, DebugBreakpointType type, size_t size)
{
	return m_breakpoints->DisableHardwareBreakpoint(location, type, size);
}


uint64_t DebuggerState::IP()
{
	if (!IsConnected())
		return 0;

	return m_adapter->GetInstructionOffset();
}


uint64_t DebuggerState::StackPointer()
{
	// TODO: we would better have the DebugAdapter either tell us which register holds the stack pointer
	if (!IsConnected())
		return 0;

	return m_adapter->GetStackPointer();
}


bool DebuggerState::SetActiveThread(const DebugThread& thread)
{
	if (!m_threads)
		return false;

	return m_threads->SetActiveThread(thread);
}


void DebuggerState::MarkDirty()
{
	m_registers->MarkDirty();
	m_threads->MarkDirty();
	m_modules->MarkDirty();
	m_memoryMap->MarkDirty();
	m_memory->MarkDirty();
}


void DebuggerState::UpdateCaches()
{
	// TODO: this is a temporary fix to address the problem of BN handing after the target exits. The core problem is
	// the debugger still tries to update caches after the target has exited and the socket is closed, so it hangs
	// while waiting for data. A proper fix is https://github.com/Vector35/debugger_native/issues/104
	if (!IsConnected())
		return;

	if (m_registers->IsDirty())
		m_registers->Update();

	if (m_threads->IsDirty())
		m_threads->Update();

	if (m_modules->IsDirty())
		m_modules->Update();
}


bool DebuggerState::GetRemoteBase(uint64_t& address)
{
	return m_modules->GetModuleBase(GetInputFile(), address);
}


void DebuggerState::ApplyBreakpoints()
{
	m_breakpoints->Apply();
}


Ref<Architecture> DebuggerState::GetRemoteArchitecture() const
{
	return m_controller->GetData()->GetDefaultArchitecture();
}


void DebuggerState::SetAdapterType(const std::string& adapter)
{
	m_adapterType = adapter;
	m_controller->NotifyEvent(DebuggerAdapterChangedEvent);
}


void DebuggerState::SetExecutablePath(const std::string& path)
{
	if (!EnsureDebugAdapterExists())
		return;

	auto settings = m_adapter->GetAdapterSettings();
	auto data = m_controller->GetData();
	auto scope = SettingsResourceScope;
	if (!settings->Contains("launch.executablePath"))
		return;

	settings->Set("launch.executablePath", path, data, scope);
}


void DebuggerState::SetInputFile(const std::string& path)
{
	if (!EnsureDebugAdapterExists())
		return;

	auto settings = m_adapter->GetAdapterSettings();
	auto data = m_controller->GetData();
	auto scope = SettingsResourceScope;
	if (!settings->Contains("common.inputFile"))
		return;

	settings->Set("common.inputFile", path, data, scope);
}


void DebuggerState::SetWorkingDirectory(const std::string& directory)
{
	if (!EnsureDebugAdapterExists())
		return;

	auto settings = m_adapter->GetAdapterSettings();
	auto data = m_controller->GetData();
	auto scope = SettingsResourceScope;
	if (!settings->Contains("launch.workingDirectory"))
		return;

	settings->Set("launch.workingDirectory", directory, data, scope);
}


void DebuggerState::SetCommandLineArguments(const std::string& arguments)
{
	if (!EnsureDebugAdapterExists())
		return;

	auto settings = m_adapter->GetAdapterSettings();
	auto data = m_controller->GetData();
	auto scope = SettingsResourceScope;
	if (!settings->Contains("launch.commandLineArguments"))
		return;

	settings->Set("launch.commandLineArguments", arguments, data, scope);
}


void DebuggerState::SetRemoteHost(const std::string& host)
{
	if (!EnsureDebugAdapterExists())
		return;

	auto settings = m_adapter->GetAdapterSettings();
	auto data = m_controller->GetData();
	auto scope = SettingsResourceScope;
	if (!settings->Contains("connect.ipAddress"))
		return;

	settings->Set("connect.ipAddress", host, data, scope);
}


void DebuggerState::SetRemotePort(uint32_t port)
{
	if (!EnsureDebugAdapterExists())
		return;

	auto settings = m_adapter->GetAdapterSettings();
	auto data = m_controller->GetData();
	auto scope = SettingsResourceScope;
	if (!settings->Contains("connect.port"))
		return;

	settings->Set("connect.port", (uint64_t)port, data, scope);
}


void DebuggerState::SetRequestTerminalEmulator(bool requested)
{
	if (!EnsureDebugAdapterExists())
		return;

	auto settings = m_adapter->GetAdapterSettings();
	auto data = m_controller->GetData();
	auto scope = SettingsResourceScope;
	if (!settings->Contains("launch.terminalEmulator"))
		return;

	settings->Set("launch.terminalEmulator", requested, data, scope);
}


void DebuggerState::SetPIDAttach(int32_t pid)
{
	if (!EnsureDebugAdapterExists())
		return;

	auto settings = m_adapter->GetAdapterSettings();
	auto data = m_controller->GetData();
	auto scope = SettingsResourceScope;
	if (!settings->Contains("attach.pid"))
		return;

	settings->Set("attach.pid", (uint64_t)pid, data, scope);
}


bool DebuggerState::EnsureDebugAdapterExists()
{
	if (m_adapter)
		return true;

	// If the adapter is nullptr, try to have the controller create the debug adapter
	m_controller->CreateDebugAdapter();
	m_adapter = m_controller->GetAdapter();
	if (m_adapter)
		return true;

	return false;
}


std::string DebuggerState::GetExecutablePath()
{
	if (!EnsureDebugAdapterExists())
		return "";

	auto settings = m_adapter->GetAdapterSettings();
	auto data = m_controller->GetData();
	auto scope = SettingsResourceScope;
	if (!settings->Contains("launch.executablePath"))
		return "";

	return settings->Get<std::string>("launch.executablePath", data, &scope);
}


std::string DebuggerState::GetInputFile()
{
	if (!EnsureDebugAdapterExists())
		return "";

	auto settings = m_adapter->GetAdapterSettings();
	auto data = m_controller->GetData();
	auto scope = SettingsResourceScope;
	if (!settings->Contains("common.inputFile"))
		return "";

	return settings->Get<std::string>("common.inputFile", data, &scope);
}


std::string DebuggerState::GetWorkingDirectory()
{
	if (!EnsureDebugAdapterExists())
		return "";

	auto settings = m_adapter->GetAdapterSettings();
	auto data = m_controller->GetData();
	auto scope = SettingsResourceScope;
	if (!settings->Contains("launch.workingDirectory"))
		return "";

	return settings->Get<std::string>("launch.workingDirectory", data, &scope);
}


std::string DebuggerState::GetCommandLineArguments()
{
	if (!EnsureDebugAdapterExists())
		return "";

	auto settings = m_adapter->GetAdapterSettings();
	auto data = m_controller->GetData();
	auto scope = SettingsResourceScope;
	if (!settings->Contains("launch.commandLineArguments"))
		return "";

	return settings->Get<std::string>("launch.commandLineArguments", data, &scope);
}


std::string DebuggerState::GetRemoteHost()
{
	if (!EnsureDebugAdapterExists())
		return "";

	auto settings = m_adapter->GetAdapterSettings();
	auto data = m_controller->GetData();
	auto scope = SettingsResourceScope;
	if (!settings->Contains("connect.ipAddress"))
		return "";

	return settings->Get<std::string>("connect.ipAddress", data, &scope);
}


uint32_t DebuggerState::GetRemotePort()
{
	if (!EnsureDebugAdapterExists())
		return 0;

	auto settings = m_adapter->GetAdapterSettings();
	auto data = m_controller->GetData();
	auto scope = SettingsResourceScope;
	if (!settings->Contains("connect.port"))
		return 0;

	return (uint32_t)settings->Get<uint64_t>("connect.port", data, &scope);
}


bool DebuggerState::GetRequestTerminalEmulator()
{
	if (!EnsureDebugAdapterExists())
		return false;

	auto settings = m_adapter->GetAdapterSettings();
	auto data = m_controller->GetData();
	auto scope = SettingsResourceScope;
	if (!settings->Contains("launch.terminalEmulator"))
		return false;

	return settings->Get<bool>("launch.terminalEmulator", data, &scope);
}


int32_t DebuggerState::GetPIDAttach()
{
	if (!EnsureDebugAdapterExists())
		return false;

	auto settings = m_adapter->GetAdapterSettings();
	auto data = m_controller->GetData();
	auto scope = SettingsResourceScope;
	if (!settings->Contains("attach.pid"))
		return 0;

	return (uint32_t)settings->Get<uint64_t>("attach.pid", data, &scope);
}
