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

#include <inttypes.h>
#include <algorithm>
#include <limits>
#include <filesystem>
#include "lldbadapter.h"
#include "thread"
#include "../../vendor/intx/intx.hpp"
#include "../debuggercontroller.h"

using namespace lldb;
using namespace BinaryNinjaDebugger;
using namespace std;

static std::string lldbArchNameForBinaryNinjaArchName(std::string name)
{
	if (name == "x86")
		return "x86";
	if (name == "x86_64")
		return "x86_64";
	else if (name == "aarch64")
		return "arm64";
	else if (name == "armv7")
		return "arm";
	else if (name == "ppc")
		return "powerpc";
	else if (name == "ppc64")
		return "powerpc64";

	return "";
}

LldbAdapter::LldbAdapter(BinaryView* data) : DebugAdapter(data)
{
	m_targetActive = false;
	SBDebugger::Initialize();
	m_debugger = SBDebugger::Create();
	if (!m_debugger.IsValid())
		LogWarn("Invalid debugger");

	m_isElFWithoutDynamicLoader = IsELFWithoutDynamicLoader(data);

	// Set auto-confirm to true so operations that ask for confirmation will proceed automatically.
	// Otherwise, the confirmation prompt will be sent to the terminal that BN is launched from, which is a very
	// confusing behavior.
	InvokeBackendCommand("settings set auto-confirm true");
	m_debugger.SetAsync(false);

	GenerateDefaultAdapterSettings(data);
}


LldbAdapter::~LldbAdapter()
{
	m_process.Destroy();
	SBDebugger::Destroy(m_debugger);
}


LldbAdapterType::LldbAdapterType() : DebugAdapterType("LLDB") {}


DebugAdapter* LldbAdapterType::Create(BinaryNinja::BinaryView* data)
{
#ifdef WIN32
	// Since we have applied delay load on liblldb.dll, we must explicitly specify the directory the liblldb.dll is in
	// and load it by ourselves. This is because the delay load only search for the directory that the binaryninja.exe
	// is in, and it does not search for the directory where the user/default plugin is in, which is exactly where
	// the liblldb.dll is located.
	// Standalone builds bundle LLDB with its helpers in the user plugin directory.
	// Internal builds place it beside the Binary Ninja executable.
	// As a note, the reason for us to apply delay load on liblldb.dll is that if we load it early, it will also load
	// the system's default dbgeng dlls, which does not work for our dbgeng adapter.
	std::string lldbDir;
	if (getenv("BN_STANDALONE_DEBUGGER") != nullptr)
		lldbDir = GetUserPluginDirectory() + "\\lldb";
	else
		lldbDir = GetInstallDirectory();

	auto lldbPath = lldbDir + '\\' + "liblldb.dll";
	auto widePath = std::filesystem::u8path(lldbPath).wstring();
	auto module = LoadLibraryExW(widePath.c_str(), nullptr,
		LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
	if (module == NULL)
		throw std::runtime_error(std::string("fail to load ") + lldbPath);
#endif

	// TODO: someone should free this.
	return new LldbAdapter(data);
}


bool LldbAdapterType::IsValidForData(BinaryNinja::BinaryView* data)
{
	//	it does not matter what the BinaryViewType is -- as long as we can connect to it, it is fine.
	return true;
}


bool LldbAdapterType::CanConnect(BinaryNinja::BinaryView* data)
{
	//	We can connect to remote lldb on any host system
	//  TODO: we need to create a new API to get available adapters, rather the
	//  DebugAdapterType::GetAvailableAdapters(), which returns true when either the CanConnect() and CanExecute()
	//  returns true.
	return true;
}


bool LldbAdapterType::CanExecute(BinaryNinja::BinaryView* data)
{
	if (data->GetTypeName() == "PE")
		return false;

	return true;
}


Ref<Settings> LldbAdapterType::RegisterAdapterSettings()
{
	Ref<Settings> settings = Settings::Instance("LLDBAdapterSettings");
	settings->SetResourceId("lldb_adapter_settings");
	settings->RegisterSetting("common.inputFile",
		R"({
			"title" : "Input File",
			"type" : "string",
			"default" : "",
			"description" : "Input file to use to find the base address of the binary view",
			"readOnly" : false,
			"uiSelectionAction" : "file"
			})");

	settings->RegisterSetting("launch.executablePath",
		R"({
			"title" : "Executable Path",
			"type" : "string",
			"default" : "",
			"description" : "Path of the executable to launch.",
			"readOnly" : false,
			"uiSelectionAction" : "file"
			})");
	settings->RegisterSetting("launch.workingDirectory",
			R"({
			"title" : "Working Directory",
			"type" : "string",
			"default" : "",
			"description" : "Working directory to launch the target in.",
			"readOnly" : false,
			"uiSelectionAction" : "directory"
			})");
	settings->RegisterSetting("launch.commandLineArguments",
			R"({
			"title" : "Command Line Arguments",
			"type" : "string",
			"default" : "",
			"description" : "Command line arguments to pass to the target",
			"readOnly" : false
			})");
	settings->RegisterSetting("launch.terminalEmulator",
			R"({
			"title" : "Run in Separate Terminal",
			"type" : "boolean",
			"default" : false,
			"description" : "Execute the target in a separate terminal. The user can then interact with the process in that terminal",
			"readOnly" : false
			})");
	settings->RegisterSetting("launch.disableAslr",
	R"({
			"title" : "Disable ASLR",
			"type" : "boolean",
			"default" : true,
			"description" : "Disable ASLR during launch.",
			"readOnly" : false
			})");
	settings->RegisterSetting("launch.redirectStdin",
		R"({
			"title" : "Redirect stdin",
			"type" : "string",
			"default" : "",
			"description" : "Redirect stdin from the selected file.",
			"readOnly" : false,
			"uiSelectionAction" : "file"
			})");
	settings->RegisterSetting("launch.redirectStdout",
		R"({
			"title" : "Redirect stdout",
			"type" : "string",
			"default" : "",
			"description" : "Redirect stdout to the selected file.",
			"readOnly" : false,
			"uiSelectionAction" : "file"
			})");
	settings->RegisterSetting("launch.redirectStderr",
		R"({
			"title" : "Redirect stderr",
			"type" : "string",
			"default" : "",
			"description" : "Redirect stderr to the selected file.",
			"readOnly" : false,
			"uiSelectionAction" : "file"
			})");
	settings->RegisterSetting("launch.environmentVariables",
		R"({
			"title" : "Environment Variables",
			"type" : "array",
			"sorted" : false,
			"default" : [],
			"description" : "Environment Variables for the target. Provide the list of in the form of [\"var1=val1\", \"var2=val2\"]",
			"readOnly" : false
			})");

	settings->RegisterSetting("connect.ipAddress",
			R"({
			"title" : "IP Address",
			"type" : "string",
			"default" : "127.0.0.1",
			"description" : "IP address of the debug stub to connect to",
			"readOnly" : false
			})");
	settings->RegisterSetting("connect.port",
			R"({
			"title" : "Port",
			"type" : "number",
			"default" : 31337,
			"minValue" : 0,
			"maxValue" : 65535,
			"description" : "Port of the debug stub to connect to",
			"readOnly" : false
			})");
	settings->RegisterSetting("connect.processPlugin",
		R"({
			"title" : "Process Plugin",
			"type" : "string",
			"enum" : ["debugserver/lldb", "gdb-remote"],
			"enumDescriptions" : [
				"The debug stub is lldb-server or debugserver",
				"The debug stub is gdb-remote"],
			"default" : "gdb-remote",
			"description" : "Process plugin to use to connect to the debug stub",
			"readOnly" : false
			})");

	settings->RegisterSetting("debugServer.ipAddress",
			R"({
			"title" : "IP Address",
			"type" : "string",
			"default" : "127.0.0.1",
			"description" : "IP address of the debug server to connect to",
			"readOnly" : false
			})");
	settings->RegisterSetting("debugServer.port",
			R"({
			"title" : "Port",
			"type" : "number",
			"default" : 31337,
			"minValue" : 0,
			"maxValue" : 65535,
			"description" : "Port of the debug server to connect to",
			"readOnly" : false
			})");
	settings->RegisterSetting("debugServer.platform",
		R"({
			"title" : "Platform",
			"type" : "string",
			"enum" : [""],
			"description" : "LLDB platform plugin to use to connect to the debug server",
			"readOnly" : false
			})");

	settings->RegisterSetting("attach.pid",
		R"({
			"title" : "PID to attach to",
			"type" : "number",
			"default" : 0,
			"minValue" : 0,
			"maxValue" : 4294967295,
			"description" : "PID of the process to attach to",
			"readOnly" : false
			})");

	settings->RegisterSetting("common.followForkMode",
		R"({
        "title": "Follow Fork Mode",
        "type": "string",
        "enum": ["default", "parent", "child"],
        "default": "default",
        "description": "Determines which process to follow when a fork occurs",
        "readOnly": false
    })");
	settings->RegisterSetting("common.initialLLDBCommand",
	R"({
        "title": "Initial LLDB Commands",
        "type": "array",
        "sorted": false,
        "default": [],
        "description": "Specifies LLDB commands to execute immediately after launching/attaching/connecting to the target",
        "readOnly": false
    })");
	settings->RegisterSetting("debugServer.disableAutoInstall",
	R"({
        "title": "Disable Auto Install",
        "type": "boolean",
        "default": true,
        "description": "Disable automatic binary upload during remote debugging. This prevents LLDB from deleting and re-uploading the binary when debugging on localhost or when the binary already exists on the remote system.",
        "readOnly": false
    })");

	return settings;
}


Ref<Settings> LldbAdapterType::GetAdapterSettings()
{
	static Ref<Settings> settings = LldbAdapterType::RegisterAdapterSettings();
	return settings;
}


void BinaryNinjaDebugger::InitLldbAdapterType()
{
	static LldbAdapterType lldbType;
	DebugAdapterType::Register(&lldbType);
}


void LldbAdapter::ApplyBreakpoints()
{
	// IDs belong to the previous target
	{
		std::lock_guard<std::mutex> lock(m_locationBreakpointsMutex);
		m_locationBreakpoints.clear();
	}

	// Apply pending software breakpoints immediately - these work fine before process starts
	for (const auto& bp : m_pendingBreakpoints)
	{
		AddBreakpoint(bp);
	}
	// Clear the pending breakpoint list so that when the adapter launch/attach/connect to the target for the next time,
	// it always gets a clean list of breakpoints from the controller.
	m_pendingBreakpoints.clear();

	// DEFER hardware breakpoints instead of applying now
	//
	// WHY: LLDB has a known issue where hardware breakpoints set before the process starts often fail to work.
	// Hardware breakpoints require the process to be running and stopped at least once so that LLDB can
	// properly register them with the CPU's hardware debug registers.
	//
	// WHEN THIS WORKS:
	// - Launch scenarios: Process will hit entry point or first instruction, we apply HW BP then
	// - Attach scenarios: Process is already running, we apply on first break
	// - Connect scenarios: Remote process is running, we apply on first break
	//
	// WHEN THIS DOESN'T WORK:
	// - If the code you want to break on executes BEFORE the first stop (very rare, usually just entry point)
	// - If LLDB is fixed in future versions and this workaround becomes unnecessary overhead
	// - Non-stop mode debugging (not currently supported anyway)
	//
	// ALTERNATIVE APPROACHES CONSIDERED:
	// - Applying immediately: Doesn't work due to LLDB bug
	// - Remove and re-add on first stop: Works but wasteful
	// - Platform-specific APIs: Same underlying issue
	//
	// Move hardware breakpoints to deferred list instead of applying now
	m_deferredHardwareBreakpoints = std::move(m_pendingHardwareBreakpoints);
	m_pendingHardwareBreakpoints.clear();

	// Set flag to apply deferred hardware breakpoints on first stop
	if (!m_deferredHardwareBreakpoints.empty())
	{
		m_needsHardwareBreakpointReapplication = true;
	}
}


bool LldbAdapter::IsELFWithoutDynamicLoader(BinaryView* data)
{
	if (!data)
		return false;

	auto name = data->GetTypeName();
	if (name != "ELF")
		return false;

	auto syms = data->GetSymbolsByName("__elf_interp");
	return syms.empty();
}


bool LldbAdapter::Execute(const std::string& path, const LaunchConfigurations& configs)
{
	return ExecuteWithArgs(path, "", "", configs);
}


bool LldbAdapter::ExecuteWithArgs(const std::string& path, const std::string& args, const std::string& workingDir,
	const LaunchConfigurations& configs)
{
	m_debugger.SetAsync(true);

	// We must start the event listener before calling CreateTarget, since CreateTarget will send out the initial
	// batch of module load events.
	std::thread thread([&]() { EventListener(); });
	thread.detach();

	SBError err;

	BNSettingsScope scope = SettingsResourceScope;
	auto data = GetData();
	auto adapterSettings = GetAdapterSettings();
	auto executablePath = adapterSettings->Get<std::string>("launch.executablePath", data, &scope);
	scope = SettingsResourceScope;
	auto workingDirectory = adapterSettings->Get<std::string>("launch.workingDirectory", data, &scope);
	scope = SettingsResourceScope;
	auto commandLineArgs = adapterSettings->Get<std::string>("launch.commandLineArguments", data, &scope);
	scope = SettingsResourceScope;
	auto inputFile = adapterSettings->Get<std::string>("common.inputFile", data, &scope);
	scope = SettingsResourceScope;
	auto separateTerminal = adapterSettings->Get<bool>("launch.terminalEmulator", data, &scope);
	scope = SettingsResourceScope;
	auto disableASLR = adapterSettings->Get<bool>("launch.disableAslr", data, &scope);
	scope = SettingsResourceScope;
	auto redirectStdin = adapterSettings->Get<std::string>("launch.redirectStdin", data, &scope);
	scope = SettingsResourceScope;
	auto redirectStdout = adapterSettings->Get<std::string>("launch.redirectStdout", data, &scope);
	scope = SettingsResourceScope;
	auto redirectStderr = adapterSettings->Get<std::string>("launch.redirectStderr", data, &scope);
	scope = SettingsResourceScope;
	auto envVariables = adapterSettings->Get<vector<string>>("launch.environmentVariables", data, &scope);
	scope = SettingsResourceScope;
	auto followForkMode = adapterSettings->Get<std::string>("common.followForkMode", data, &scope);
	scope = SettingsResourceScope;
	auto initialLLDBCommand = adapterSettings->Get<vector<string>>("common.initialLLDBCommand", data, &scope);

	// The target must be created with the executable that will actually be launched, which may differ from the
	// analyzed input file. For example, when analyzing a shared library but setting the executable path to the main
	// executable that loads it, using the input file here would make LLDB try to launch the shared library directly.
	// Since a shared library cannot be exec'd, dyld falls back to launching /bin/sh.
	// See https://github.com/Vector35/debugger/issues/1104
	auto targetFile = executablePath.empty() ? inputFile : executablePath;
	CreateTarget(targetFile);

	if (!m_target.IsValid())
	{
		DebuggerEvent event;
		event.type = LaunchFailureEventType;
		event.data.errorData.shortError = "LLDB failed to create target.";
		event.data.errorData.error =
			fmt::format("LLDB Failed to create target with \"{}\"", err.GetCString() ? err.GetCString() : "");
		PostDebuggerEvent(event);
		return false;
	}

	m_targetActive = true;
	// Breakpoints are added to this adapter right after the adapter gets created. However, at that time, the target is
	// not created yet, so there is no way the adapter could apply the breakpoints to the target. Instead, the adapter
	// stores all the breakpoints in m_pendingBreakpoints, and applies them when launching/connecting/attaching to the
	// target.
	ApplyBreakpoints();

	if (Settings::Instance()->Get<bool>("debugger.stopAtEntryPoint") && m_hasEntryFunction)
		AddBreakpoint(ModuleNameAndOffset(inputFile, m_entryPoint - m_start));

	// TODO: the adapter should record whether it is connected to a debug server itself, rather than relying on the
	// info from the configs dict
	if (GetController()->IsConnectedToDebugServer())
	{
		// During remote debugging. lldb will try to upload the samples to the working directory before launching.
		// The working directory defaults to the path the lldb-server is in, which is likely not the intended one.
		// Here we set the remote working directory to the one specified by the user
		auto result = InvokeBackendCommand(fmt::format("platform settings -w \"{}\"", workingDirectory));
	}

	if (followForkMode != "default")
		InvokeBackendCommand(fmt::format("settings set target.process.follow-fork-mode \"{}\"", followForkMode));

	if (!initialLLDBCommand.empty())
	{
		for (const auto& command : initialLLDBCommand)
		{
			if (command.empty())
				continue;
			InvokeBackendCommand(command);
		}
	}

	std::string launchCommand = "process launch";
	if (Settings::Instance()->Get<bool>("debugger.stopAtSystemEntryPoint") ||
	        (m_isElFWithoutDynamicLoader && (executablePath == inputFile)))
		launchCommand += " --stop-at-entry";

	if (separateTerminal)
		launchCommand += " --tty";

	if (!workingDirectory.empty())
		launchCommand += fmt::format(" --working-dir \"{}\"", workingDirectory);

	launchCommand += " --disable-aslr ";
	launchCommand += disableASLR ? "true" : "false";

	if (!redirectStdin.empty())
		launchCommand += fmt::format(" --stdin \"{}\"", redirectStdin);

	if (!redirectStdout.empty())
		launchCommand += fmt::format(" --stdout \"{}\"", redirectStdout);

	if (!redirectStderr.empty())
		launchCommand += fmt::format(" --stderr \"{}\"", redirectStderr);

	if (!envVariables.empty())
	{
		for (const auto& var : envVariables)
		{
			if (var.empty())
				continue;
			launchCommand += fmt::format(" --environment \"{}\"", var);
		}
	}

	if (!commandLineArgs.empty())
		launchCommand += (" -- " + commandLineArgs);

	LogWarn("LLDB launchCommand: %s", launchCommand.c_str());

	auto result = InvokeBackendCommand(launchCommand);
	DebuggerEvent evt;
	evt.type = BackendMessageEventType;
	evt.data.messageData.message = result;
	PostDebuggerEvent(evt);

	m_process = m_target.GetProcess();
	if (!m_process.IsValid() || (m_process.GetState() == StateType::eStateInvalid) || (result.rfind("error: ", 0) == 0))
	{
		auto it = result.find_last_not_of('\n');
		result.erase(it + 1);
		DebuggerEvent event;
		event.type = LaunchFailureEventType;
		event.data.errorData.shortError = fmt::format("LLDB failed to launch target.");
		event.data.errorData.error = fmt::format("LLDB Failed to launch target with \"{}\"", result.c_str());
		PostDebuggerEvent(event);
		return false;
	}
	return true;
}


bool LldbAdapter::Attach(std::uint32_t pid)
{
	m_debugger.SetAsync(true);

	std::thread thread([&]() { EventListener(); });
	thread.detach();

	SBError err;

	BNSettingsScope scope = SettingsResourceScope;
	auto data = GetData();
	auto adapterSettings = GetAdapterSettings();
	auto inputFile = adapterSettings->Get<std::string>("common.inputFile", data, &scope);
	scope = SettingsResourceScope;
	auto attachPID = adapterSettings->Get<uint64_t>("attach.pid", data, &scope);
	scope = SettingsResourceScope;
	auto followForkMode = adapterSettings->Get<std::string>("common.followForkMode", data, &scope);
	scope = SettingsResourceScope;
	auto initialLLDBCommand = adapterSettings->Get<vector<string>>("common.initialLLDBCommand", data, &scope);

	CreateTarget(inputFile);

	if (!m_target.IsValid())
	{
		DebuggerEvent event;
		event.type = LaunchFailureEventType;
		event.data.errorData.shortError = fmt::format("LLDB failed to attach to target.");
		event.data.errorData.error =
			fmt::format("LLDB failed to attach to target with \"{}\"", err.GetCString() ? err.GetCString() : "");
		PostDebuggerEvent(event);
		return false;
	}

	m_targetActive = true;
	ApplyBreakpoints();

	if (followForkMode != "default")
		InvokeBackendCommand(fmt::format("settings set target.process.follow-fork-mode \"{}\"", followForkMode));

	if (!initialLLDBCommand.empty())
	{
		for (const auto& command : initialLLDBCommand)
		{
			if (command.empty())
				continue;
			InvokeBackendCommand(command);
		}
	}

	SBAttachInfo info(attachPID);
	m_process = m_target.Attach(info, err);
	if (!m_process.IsValid() || (m_process.GetState() == StateType::eStateInvalid) || err.Fail())
	{
		DebuggerEvent event;
		event.type = LaunchFailureEventType;
		event.data.errorData.shortError = fmt::format("LLDB failed to attach to target.");
		event.data.errorData.error =
			fmt::format("LLDB Failed to attach to target with \"{}\"", err.GetCString() ? err.GetCString() : "");
		PostDebuggerEvent(event);
		return false;
	}

	// LLDB event listener does not get an event when the attach operation completes, so we must send an event here.
	// This is NOT needed for Connect(), since LLDB event listener sends an event in that case.
	DebuggerEvent dbgevt;
	dbgevt.type = AdapterStoppedEventType;
	dbgevt.data.targetStoppedData.reason = InitialBreakpoint;
	PostDebuggerEvent(dbgevt);
	return true;
}


bool LldbAdapter::CreateTarget(const std::string &file)
{
	// We try different ways to create a target until one of them works...
	auto archName = lldbArchNameForBinaryNinjaArchName(m_defaultArchitecture);
	std::string triple = "";
	if (!archName.empty())
		triple = archName + "-unknown-none";

	m_target = m_debugger.CreateTargetWithFileAndArch(file.c_str(), archName.c_str());
	if (m_target.IsValid())
		return true;

	m_target = m_debugger.CreateTargetWithFileAndArch(file.c_str(), "");
	if (m_target.IsValid())
		return true;

	SBError err;
	m_target = m_debugger.CreateTarget(file.c_str(), triple.c_str(), "", true, err);
	if (m_target.IsValid())
		return true;

	m_target = m_debugger.CreateTarget(file.c_str(), "", "", true, err);
	if (m_target.IsValid())
		return true;

	m_target = m_debugger.CreateTarget("", "", "", true, err);
	if (m_target.IsValid())
		return true;

	return false;
}



bool LldbAdapter::Connect(const std::string& server, std::uint32_t port)
{
	m_debugger.SetAsync(true);

	std::thread thread([&]() { EventListener(); });
	thread.detach();

	SBError err;

	BNSettingsScope scope = SettingsResourceScope;
	auto data = GetData();
	auto adapterSettings = GetAdapterSettings();
	auto inputFile = adapterSettings->Get<std::string>("common.inputFile", data, &scope);
	scope = SettingsResourceScope;
	auto ipAddress = adapterSettings->Get<std::string>("connect.ipAddress", data, &scope);
	scope = SettingsResourceScope;
	auto serverPort = adapterSettings->Get<uint64_t>("connect.port", data, &scope);
	scope = SettingsResourceScope;
	auto processPlugin = adapterSettings->Get<std::string>("connect.processPlugin", data, &scope);
	scope = SettingsResourceScope;
	auto followForkMode = adapterSettings->Get<std::string>("common.followForkMode", data, &scope);
	scope = SettingsResourceScope;
	auto initialLLDBCommand = adapterSettings->Get<vector<string>>("common.initialLLDBCommand", data, &scope);

	CreateTarget(inputFile);

	if (!m_target.IsValid())
	{
		DebuggerEvent event;
		event.type = LaunchFailureEventType;
		event.data.errorData.shortError = fmt::format("LLDB failed to connect to target.");
		event.data.errorData.error =
			fmt::format("LLDB failed to connect to target with \"{}\"", err.GetCString() ? err.GetCString() : "");
		PostDebuggerEvent(event);
		return false;
	}

	m_targetActive = true;
	ApplyBreakpoints();

	if (followForkMode != "default")
		InvokeBackendCommand(fmt::format("settings set target.process.follow-fork-mode \"{}\"", followForkMode));

	if (!initialLLDBCommand.empty())
	{
		for (const auto& command : initialLLDBCommand)
		{
			if (command.empty())
				continue;
			InvokeBackendCommand(command);
		}
	}

	if (Settings::Instance()->Get<bool>("debugger.stopAtEntryPoint") && m_hasEntryFunction)
		AddBreakpoint(ModuleNameAndOffset(inputFile, m_entryPoint - m_start));

	std::string url = fmt::format("connect://{}:{}", ipAddress, serverPort);
	SBListener listener;
	const char* plugin = nullptr;
	if (!processPlugin.empty() && processPlugin != "debugserver/lldb")
		plugin = processPlugin.c_str();
	m_process = m_target.ConnectRemote(listener, url.c_str(), plugin, err);
	if (!m_process.IsValid() || (m_process.GetState() == StateType::eStateInvalid) || err.Fail())
	{
		DebuggerEvent event;
		event.type = LaunchFailureEventType;
		event.data.errorData.shortError = fmt::format("LLDB failed to connect to target.");
		event.data.errorData.error =
			fmt::format("LLDB Failed to connect to target with \"{}\"", err.GetCString() ? err.GetCString() : "");
		PostDebuggerEvent(event);
		return false;
	}
	return true;
}


bool LldbAdapter::Detach()
{
	std::unique_lock<std::mutex> lock(m_quitingMutex);
	SBError error = m_process.Detach();
	if (error.Success())
		return true;

	// There is a situation where the reqeust to Quit or Detach can fail, and the target will continue to execute but
	// the DebuggerController is freed. To avoid UAF, when that happens, make sure at least we break from the
	// EventListener() loop
	m_userRequestedQuit = true;
	return false;
}


bool LldbAdapter::Quit()
{
	std::unique_lock<std::mutex> lock(m_quitingMutex);
	SBError error = m_process.Kill();
	if (error.Success())
		return true;

	// There is a situation where the reqeust to Quit or Detach can fail, and the target will continue to execute but
	// the DebuggerController is freed. To avoid UAF, when that happens, make sure at least we break from the
	// EventListener() loop
	m_userRequestedQuit = true;
	return false;
}


std::vector<DebugProcess> LldbAdapter::GetProcessList()
{
	std::vector<DebugProcess> debug_processes {};

	std::istringstream processList(InvokeBackendCommand("platform process list"));
	std::string line;

	while (getline(processList, line, '\n'))
	{
		uint32_t pid{};

		// skip header lines and lines that have len <= 56
		if (line.rfind("matching processes were found on") != std::string::npos
			|| line.rfind("PID    PARENT USER") != std::string::npos
			|| line.rfind("====== ======") != std::string::npos
			|| line.size() <= 56)
		{
			continue;
		}

		if (sscanf(line.c_str(), "%d", &pid) == 0)
			continue;

		// example output lines:
		//	1268   944                                              csrss.exe
		//  37635  9677   xusheng    arm64-apple-*                  Code Helper (Renderer)
		//
		// we've 56 bytes until process name which is calculated like this:
		// (6 + 1) + (6 + 1) + (10 + 1) + (30 + 1)

		std::string processName(std::next(line.begin(), 56), line.end());

		debug_processes.emplace_back(pid, processName);
	}

	return debug_processes;
}


std::uint32_t LldbAdapter::GetActivePID()
{
	if (!m_process.IsValid())
		return 0;

	return (uint32_t)m_process.GetProcessID();
}


std::vector<DebugThread> LldbAdapter::GetThreadList()
{
	size_t threadCount = m_process.GetNumThreads();
	std::vector<DebugThread> result;
	for (size_t i = 0; i < threadCount; i++)
	{
		SBThread thread = m_process.GetThreadAtIndex(i);
		if (!thread.IsValid())
			continue;
		auto tid = thread.GetThreadID();
		uint64_t pc = 0;

		size_t frameCount = thread.GetNumFrames();
		if (frameCount > 0)
		{
			SBFrame frame = thread.GetFrameAtIndex(0);
			if (frame.IsValid())
				pc = frame.GetPC();
		}
		result.emplace_back((uint32_t)tid, pc);
	}
	return result;
}


DebugThread LldbAdapter::GetActiveThread() const
{
	SBThread thread = m_process.GetSelectedThread();
	if (!thread.IsValid())
		return DebugThread {};

	auto tid = thread.GetThreadID();

	uint64_t pc = 0;
	size_t frameCount = thread.GetNumFrames();
	if (frameCount > 0)
	{
		SBFrame frame = thread.GetFrameAtIndex(0);
		if (frame.IsValid())
			pc = frame.GetPC();
	}

	return DebugThread((uint32_t)tid, pc);
}


uint32_t LldbAdapter::GetActiveThreadId() const
{
	SBThread thread = m_process.GetSelectedThread();
	if (!thread.IsValid())
		return 0;

	auto tid = thread.GetThreadID();
	// TODO: we should probably change the return value to uint64_t
	return (uint32_t)tid;
}


bool LldbAdapter::SetActiveThread(const DebugThread& thread)
{
	return SetActiveThreadId(thread.m_tid);
}


bool LldbAdapter::SetActiveThreadId(std::uint32_t tid)
{
	return m_process.SetSelectedThreadByID(tid);
}


bool LldbAdapter::SuspendThread(std::uint32_t tid)
{
	SBError error;
	SBThread thread = m_process.GetThreadByID(tid);
	if (!thread.IsValid())
		return false;

	if (!thread.Suspend(error))
		return false;

	if (!error.Success())
		return false;

	return true;
}

bool LldbAdapter::ResumeThread(std::uint32_t tid)
{
	SBError error;
	SBThread thread = m_process.GetThreadByID(tid);
	if (!thread.IsValid())
		return false;

	if (!thread.Resume(error))
		return false;

	if (!error.Success())
		return false;

	return true;
}


std::vector<DebugFrame> LldbAdapter::GetFramesOfThread(uint32_t tid)
{
	size_t threadCount = m_process.GetNumThreads();
	std::vector<DebugFrame> result;
	result.reserve(threadCount);
	for (size_t i = 0; i < threadCount; i++)
	{
		SBThread thread = m_process.GetThreadAtIndex(i);
		if (!thread.IsValid())
			continue;
		if (tid == thread.GetThreadID())
		{
			uint32_t frameCount = thread.GetNumFrames();
			for (uint32_t j = 0; j < frameCount; j++)
			{
				SBFrame frame = thread.GetFrameAtIndex(j);
				if (!frame.IsValid())
					continue;
				SBModule module = frame.GetModule();
				SBFileSpec fileSpec = module.GetFileSpec();
				std::string modulePath;
				if (fileSpec.GetFilename())
					modulePath = fileSpec.GetFilename();

				uint64_t startAddress = 0;
				SBFunction function = frame.GetFunction();
				if (function.IsValid())
				{
					startAddress = function.GetStartAddress().GetLoadAddress(m_target);
				}
				else
				{
					SBSymbol symbol = frame.GetSymbol();
					if (symbol.IsValid())
						startAddress = symbol.GetStartAddress().GetLoadAddress(m_target);
				}

				std::string frameFunctionName;
				if (frame.GetFunctionName())
					frameFunctionName = std::string(frame.GetFunctionName());
				DebugFrame f(
					j, frame.GetPC(), frame.GetSP(), frame.GetFP(), frameFunctionName, startAddress, modulePath);
				result.push_back(f);
			}
			return result;
		}
	}
	return result;
}


DebugBreakpoint LldbAdapter::AddBreakpoint(const std::uintptr_t address, unsigned long breakpoint_type)
{
	// Check if this is a hardware breakpoint type
	if (breakpoint_type == HardwareExecuteBreakpoint)
	{
		if (AddHardwareBreakpoint(address, HardwareExecuteBreakpoint))
			return DebugBreakpoint(address, 0, true, HardwareExecuteBreakpoint);
		else
			return DebugBreakpoint {};
	}
	
	// Default software breakpoint
	SBBreakpoint bp = m_target.BreakpointCreateByAddress(address);
	if (!bp.IsValid())
		return DebugBreakpoint {};

	return DebugBreakpoint(address, bp.GetID(), bp.IsEnabled(), SoftwareBreakpoint);
}


bool LldbAdapter::ResolveModuleAddress(const ModuleNameAndOffset& location, uint64_t& address)
{
	// Try to find the module in the loaded module list
	auto modules = GetModuleList();
	for (const auto& module : modules)
	{
		if (module.IsSameBaseModule(location.module) && module.m_address != LLDB_INVALID_ADDRESS)
		{
			address = module.m_address + location.offset;
			return true;
		}
	}

	// Module not found - caller should fall back to module+offset handling
	return false;
}


uint64_t LldbAdapter::GetModuleFileBase(const std::string& moduleName)
{
	// The analyzed file: Binary Ninja already knows its base, even before LLDB has seen the module
	auto data = GetData();
	BNSettingsScope scope = SettingsResourceScope;
	auto inputFile = GetAdapterSettings()->Get<std::string>("common.inputFile", data, &scope);
	if (DebugModule::IsSameBaseModule(moduleName, inputFile)
		|| DebugModule::IsSameBaseModule(moduleName, data->GetFile()->GetOriginalFilename()))
		return m_originalImageBase;

	// A module LLDB already has. Prefer an exact path match over a file name match.
	SBModule match;
	for (uint32_t i = 0; i < m_target.GetNumModules(); i++)
	{
		SBModule module = m_target.GetModuleAtIndex(i);
		char path[1024];
		size_t len = module.GetFileSpec().GetPath(path, sizeof(path));
		std::string modulePath(path, len);
		if (modulePath == moduleName)
		{
			match = module;
			break;
		}
		if (!match.IsValid() && DebugModule::IsSameBaseModule(modulePath, moduleName))
			match = module;
	}

	if (match.IsValid())
	{
		uint64_t base = match.GetObjectFileHeaderAddress().GetFileAddress();
		if (base != LLDB_INVALID_ADDRESS)
			return base;
	}

	// Not seen yet. ELF and Mach-O shared libraries are normally based at 0, PE DLLs are not.
	LogWarn("Base of module \"%s\" is unknown, assuming 0. The breakpoint may not be hit.", moduleName.c_str());
	return 0;
}


DebugBreakpoint LldbAdapter::AddBreakpoint(const ModuleNameAndOffset& location, unsigned long breakpoint_type)
{
	if (!m_targetActive)
	{
		if (std::find(m_pendingBreakpoints.begin(), m_pendingBreakpoints.end(), location) == m_pendingBreakpoints.end())
			m_pendingBreakpoints.push_back(location);
	}
	else
	{
		CreateLocationBreakpoint(location, false);
	}

	return DebugBreakpoint {};
}


bool LldbAdapter::RemoveBreakpoint(const DebugBreakpoint& breakpoint)
{
	// This is what gets called when we delete a breakpoint from the controller. Because the adapter would have no
	// convenient way of mapping a ModuleNameAndOffset to an actual address, so the controller uses the address of the
	// breakpoint to carry out deletion.

	// Only the address is valid. We cannot use the .m_id info.
	bool ok = false;
	uint64_t address = breakpoint.m_address;
	for (uint32_t i = 0; i < m_target.GetNumBreakpoints(); i++)
	{
		auto bp = m_target.GetBreakpointAtIndex(i);
		for (size_t j = 0; j < bp.GetNumLocations(); j++)
		{
			auto location = bp.GetLocationAtIndex((uint32_t)j);
			auto bpAddress = location.GetAddress().GetLoadAddress(m_target);
			if (address == bpAddress)
			{
				ok |= m_target.BreakpointDelete(bp.GetID());
				break;
			}
		}
	}
	return ok;
}


bool LldbAdapter::RemoveBreakpoint(const ModuleNameAndOffset& breakpoint)
{
	// This function is actually never called, because the adapter handles the cache of the breakpoints when the target
	// is inactive. When the target is active, the `LldbAdapter::RemoveBreakpoint(const DebugBreakpoint & breakpoint)`
	// above is called.
	auto it = std::find(m_pendingBreakpoints.begin(), m_pendingBreakpoints.end(), breakpoint);
	if (it != m_pendingBreakpoints.end())
		m_pendingBreakpoints.erase(it);
	return true;
}


bool LldbAdapter::CreateLocationBreakpoint(const ModuleNameAndOffset& location, bool hardware)
{
	uint64_t address = location.offset + GetModuleFileBase(location.module);
	std::string command = fmt::format(
		"breakpoint set -s \"{}\" -a 0x{:x}{}", location.module, address, hardware ? " -H" : "");

	std::string output;
	bool created = false;
	{
		std::lock_guard<std::mutex> lock(m_locationBreakpointsMutex);
		for (const auto& bp : m_locationBreakpoints)
		{
			if (bp.hardware == hardware && bp.location == location && m_target.FindBreakpointByID(bp.id).IsValid())
				return true;
		}

		// Take the ID from this command's own output. Reading the newest breakpoint from the target instead could
		// pick up one created concurrently by someone else.
		output = InvokeBackendCommand(command);
		unsigned int id = 0;
		if (sscanf(output.c_str(), "Breakpoint %u:", &id) == 1)
		{
			m_locationBreakpoints.push_back({location, hardware, static_cast<break_id_t>(id)});
			created = true;
		}
		else
		{
			LogWarn("Failed to set a breakpoint at %s+0x%" PRIx64 ": %s", location.module.c_str(), location.offset,
				output.c_str());
		}
	}

	DebuggerEvent evt;
	evt.type = BackendMessageEventType;
	evt.data.messageData.message = output;
	PostDebuggerEvent(evt);
	return created;
}


bool LldbAdapter::DeleteLocationBreakpoint(const ModuleNameAndOffset& location, bool hardware)
{
	std::lock_guard<std::mutex> lock(m_locationBreakpointsMutex);
	bool ok = false;
	for (auto it = m_locationBreakpoints.begin(); it != m_locationBreakpoints.end();)
	{
		if (it->hardware == hardware && it->location == location)
		{
			ok |= m_target.BreakpointDelete(it->id);
			it = m_locationBreakpoints.erase(it);
		}
		else
		{
			++it;
		}
	}
	return ok;
}


bool LldbAdapter::AddBreakpointByLocation(const ModuleNameAndOffset& location)
{
	// A breakpoint outside any module can only be added by address
	if (location.module.empty())
		return false;

	return m_targetActive && CreateLocationBreakpoint(location, false);
}


bool LldbAdapter::RemoveBreakpointByLocation(const ModuleNameAndOffset& location)
{
	return DeleteLocationBreakpoint(location, false);
}


// TODO: this should be deprecated
std::vector<DebugBreakpoint> LldbAdapter::GetBreakpointList() const
{
	return std::vector<DebugBreakpoint>();
}


bool LldbAdapter::AddHardwareBreakpoint(uint64_t address, DebugBreakpointType type, size_t size)
{
	if (!m_targetActive)
	{
		// Cache the hardware breakpoint to be applied when target becomes active
		PendingHardwareBreakpoint pending(address, type, size);
		if (std::find(m_pendingHardwareBreakpoints.begin(), m_pendingHardwareBreakpoints.end(), pending)
			== m_pendingHardwareBreakpoints.end())
		{
			m_pendingHardwareBreakpoints.push_back(pending);
		}
		return true;
	}

	switch (type)
	{
		case HardwareExecuteBreakpoint:
		{
			// Hardware execution breakpoints are not implemented in LLDB on x86/x64 Linux
			// The underlying NativeRegisterContextDBReg_x86 only implements watchpoints, not breakpoints
			// See: https://github.com/llvm/llvm-project/issues/XXXXX (to be filed)
			std::string arch = GetTargetArchitecture();
			if (arch == "x86_64" || arch == "i386")
			{
				LogWarn("Hardware execution breakpoints are not supported on x86/x64 with LLDB");
				return false;
			}

			// Use LLDB command to set hardware execution breakpoint
			std::string command = fmt::format("breakpoint set --address 0x{:x} -H", address);
			auto result = InvokeBackendCommand(command);
			return result.find("Breakpoint") != std::string::npos;
		}
		case HardwareReadBreakpoint:
		{
			// Use LLDB watchpoint command for read
			std::string command = fmt::format("watchpoint set expression -w read -s {} -- 0x{:x}", size, address);
			auto result = InvokeBackendCommand(command);
			return result.find("Watchpoint") != std::string::npos;
		}
		case HardwareWriteBreakpoint:
		{
			// Use LLDB watchpoint command for write
			std::string command = fmt::format("watchpoint set expression -w write -s {} -- 0x{:x}", size, address);
			auto result = InvokeBackendCommand(command);
			return result.find("Watchpoint") != std::string::npos;
		}
		case HardwareAccessBreakpoint:
		{
			// Use LLDB watchpoint command for read/write
			std::string command = fmt::format("watchpoint set expression -w read_write -s {} -- 0x{:x}", size, address);
			auto result = InvokeBackendCommand(command);
			return result.find("Watchpoint") != std::string::npos;
		}
		default:
			return false;
	}
}


bool LldbAdapter::RemoveHardwareBreakpoint(uint64_t address, DebugBreakpointType type, size_t size)
{
	if (!m_targetActive)
	{
		// Remove from pending list if target is not active
		PendingHardwareBreakpoint pending(address, type, size);

		// Check pending list first
		auto it = std::find(m_pendingHardwareBreakpoints.begin(), m_pendingHardwareBreakpoints.end(), pending);
		if (it != m_pendingHardwareBreakpoints.end())
		{
			m_pendingHardwareBreakpoints.erase(it);
			return true;
		}

		// Also check deferred list (hardware breakpoints waiting for first stop due to LLDB bug workaround)
		auto deferredIt = std::find(m_deferredHardwareBreakpoints.begin(), m_deferredHardwareBreakpoints.end(), pending);
		if (deferredIt != m_deferredHardwareBreakpoints.end())
		{
			m_deferredHardwareBreakpoints.erase(deferredIt);
			// Clear the reapplication flag if no more deferred breakpoints
			if (m_deferredHardwareBreakpoints.empty())
			{
				m_needsHardwareBreakpointReapplication = false;
			}
			return true;
		}

		return false;
	}

	switch (type)
	{
		case HardwareExecuteBreakpoint:
		{
			// Find and delete hardware breakpoint at address
			for (size_t i = 0; i < m_target.GetNumBreakpoints(); i++)
			{
				auto bp = m_target.GetBreakpointAtIndex(i);
				if (bp.IsHardware())
				{
					for (size_t j = 0; j < bp.GetNumLocations(); j++)
					{
						auto location = bp.GetLocationAtIndex(j);
						auto bpAddress = location.GetAddress().GetLoadAddress(m_target);
						if (address == bpAddress)
						{
							return m_target.BreakpointDelete(bp.GetID());
						}
					}
				}
			}
			return false;
		}
		case HardwareReadBreakpoint:
		case HardwareWriteBreakpoint:
		case HardwareAccessBreakpoint:
		{
			// Find and delete watchpoint at address
			for (size_t i = 0; i < m_target.GetNumWatchpoints(); i++)
			{
				auto wp = m_target.GetWatchpointAtIndex(i);
				if (wp.GetWatchAddress() == address)
				{
					return m_target.DeleteWatchpoint(wp.GetID());
				}
			}
			return false;
		}
		default:
			return false;
	}
}


bool LldbAdapter::AddHardwareBreakpoint(const ModuleNameAndOffset& location, DebugBreakpointType type, size_t size)
{
	if (!m_targetActive)
	{
		// Target not active - add to pending list with module+offset
		PendingHardwareBreakpoint pending(location, type, size);
		// Also populate the address field for UI display purposes
		pending.address = location.offset + m_originalImageBase;
		if (std::find(m_pendingHardwareBreakpoints.begin(), m_pendingHardwareBreakpoints.end(), pending)
			== m_pendingHardwareBreakpoints.end())
		{
			m_pendingHardwareBreakpoints.push_back(pending);
		}
		return true;
	}
	else
	{
		// Target is active - try to resolve module+offset to absolute address
		uint64_t addr;
		bool resolved = ResolveModuleAddress(location, addr);

		switch (type)
		{
			case HardwareExecuteBreakpoint:
			{
				// Hardware execution breakpoints are not implemented in LLDB on x86/x64 Linux
				// The underlying NativeRegisterContextDBReg_x86 only implements watchpoints, not breakpoints
				// See: https://github.com/llvm/llvm-project/issues/XXXXX (to be filed)
				std::string arch = GetTargetArchitecture();
				if (arch == "x86_64" || arch == "i386")
				{
					LogWarn("Hardware execution breakpoints are not supported on x86/x64 with LLDB");
					return false;
				}

				return CreateLocationBreakpoint(location, true);
			}
			case HardwareReadBreakpoint:
			case HardwareWriteBreakpoint:
			case HardwareAccessBreakpoint:
			{
				// For watchpoints, we need an absolute address
				// LLDB watchpoints don't have direct module+offset syntax
				if (!resolved)
				{
					LogWarn("Module %s is not loaded, so the watchpoint at offset 0x%" PRIx64 " was not set",
						location.module.c_str(), location.offset);

					// If module not resolved, we can't set the watchpoint yet
					// Add to pending list
					PendingHardwareBreakpoint pending(location, type, size);
					pending.address = location.offset + m_originalImageBase;
					if (std::find(m_pendingHardwareBreakpoints.begin(), m_pendingHardwareBreakpoints.end(), pending)
						== m_pendingHardwareBreakpoints.end())
					{
						m_pendingHardwareBreakpoints.push_back(pending);
					}
					return true;
				}
				return AddHardwareBreakpoint(addr, type, size);
			}
			default:
				return false;
		}
	}
}


bool LldbAdapter::RemoveHardwareBreakpoint(const ModuleNameAndOffset& location, DebugBreakpointType type, size_t size)
{
	if (!m_targetActive)
	{
		// Target not active - remove from pending list using module+offset
		PendingHardwareBreakpoint pending(location, type, size);

		auto it = std::find(m_pendingHardwareBreakpoints.begin(), m_pendingHardwareBreakpoints.end(), pending);
		if (it != m_pendingHardwareBreakpoints.end())
		{
			m_pendingHardwareBreakpoints.erase(it);
			return true;
		}

		// Also check deferred list
		auto deferredIt = std::find(m_deferredHardwareBreakpoints.begin(), m_deferredHardwareBreakpoints.end(), pending);
		if (deferredIt != m_deferredHardwareBreakpoints.end())
		{
			m_deferredHardwareBreakpoints.erase(deferredIt);
			if (m_deferredHardwareBreakpoints.empty())
			{
				m_needsHardwareBreakpointReapplication = false;
			}
			return true;
		}

		return false;
	}
	else
	{
		// Target is active - try to resolve module+offset to absolute address and remove
		if (type == HardwareExecuteBreakpoint && DeleteLocationBreakpoint(location, true))
			return true;

		uint64_t address;
		if (ResolveModuleAddress(location, address))
		{
			return RemoveHardwareBreakpoint(address, type, size);
		}
		// Module not resolved - remove the queued entry so that it does not come back on the next launch
		auto it = std::find(m_pendingHardwareBreakpoints.begin(), m_pendingHardwareBreakpoints.end(),
			PendingHardwareBreakpoint(location, type, size));
		if (it != m_pendingHardwareBreakpoints.end())
		{
			m_pendingHardwareBreakpoints.erase(it);
			return true;
		}
		return false;
	}
}


static intx::uint512 SBValueToUint512(lldb::SBValue& reg_val) {
	using namespace lldb;
	using namespace intx;

	const intx::uint512 error_value = ~intx::uint512{0};

	if (!reg_val.IsValid())
		return error_value;

	size_t size = reg_val.GetByteSize();
	if (size == 0 || size > 64)
		return error_value;

	// Fast path for small registers
	if (size <= 8)
		return intx::uint512{reg_val.GetValueAsUnsigned(0)};

	// Wide registers: read raw bytes
	SBData data = reg_val.GetData();
	if (!data.IsValid() || data.GetByteSize() != size)
		return error_value;

	uint8_t buffer[64] = {};
	SBError error;
	if (!data.ReadRawData(error, 0, buffer, size))
		return error_value;

	return le::load<intx::uint512>(buffer);
}


std::unordered_map<std::string, DebugRegister> LldbAdapter::ReadAllRegisters()
{
	std::unordered_map<std::string, DebugRegister> result;

	SBThread thread = m_process.GetSelectedThread();
	if (!thread.IsValid())
		return result;

	size_t frameCount = thread.GetNumFrames();
	if (frameCount == 0)
		return result;

	SBFrame frame = thread.GetFrameAtIndex(0);
	if (!frame.IsValid())
		return result;

	size_t regIndex = 0;
	SBValueList regGroups = frame.GetRegisters();
	uint32_t numGroups = regGroups.GetSize();
	for (uint32_t i = 0; i < numGroups; i++)
	{
		SBValue regGroupInfo = regGroups.GetValueAtIndex(i);
		if (!regGroupInfo.IsValid())
			continue;

		uint32_t numRegs = regGroupInfo.GetNumChildren();
		for (uint32_t j = 0; j < numRegs; j++)
		{
			SBValue reg = regGroupInfo.GetChildAtIndex(j);
			// TODO: register width and internal index
			// Right now we basically rely on LLDB to always return the registers in the same order

			// SBValue::GetName() sometimes returns NULL on the second call. So we must get its value only once and save
			// it. Calling it twice causes problem.
			const char* regNameStr = reg.GetName();
			if (reg.IsValid() && (regNameStr != nullptr))
			{
				std::string regName(regNameStr);
				if (!regName.empty())
					result[regName] = DebugRegister(regName, SBValueToUint512(reg), reg.GetByteSize() * 8, regIndex++);
			}
		}
	}
	return result;
}


DebugRegister LldbAdapter::ReadRegister(const std::string& name)
{
	DebugRegister result {};

	SBThread thread = m_process.GetSelectedThread();
	if (!thread.IsValid())
		return result;

	size_t frameCount = thread.GetNumFrames();
	if (frameCount == 0)
		return result;

	SBFrame frame = thread.GetFrameAtIndex(0);
	if (!frame.IsValid())
		return result;

	SBValueList regGroups = frame.GetRegisters();
	uint32_t numGroups = regGroups.GetSize();
	for (uint32_t i = 0; i < numGroups; i++)
	{
		SBValue regGroupInfo = regGroups.GetValueAtIndex(i);
		uint32_t numRegs = regGroupInfo.GetNumChildren();
		for (uint32_t j = 0; j < numRegs; j++)
		{
			SBValue reg = regGroupInfo.GetChildAtIndex(j);
			// SBValue::GetName() can return NULL; comparing a std::string against a nullptr is undefined behavior
			const char* regName = reg.GetName();
			if (regName != nullptr && name == regName)
				// TODO: register width and internal index
				return DebugRegister(name, SBValueToUint512(reg), 0, 0);
		}
	}
	return result;
}


// Helper function to convert a register value to a string recognized by LLDB
static std::string RegisterValueToLLDBString(const intx::uint512& value, SBValue& reg)
{
	size_t size = reg.GetByteSize();
	if (size == 0 || size > 64)
		return {};

	// If the register size is less than or equal to 8 bytes
	if (size <= 8)
		return fmt::format("0x{:x}", (uint64_t)value);

	// Handle values larger than 8 bytes
	// Example: {0x02 0x29 0x02 0x3c 0x02 0x4f 0x02 0x62 0x02 0x75 0x02 0x98 0x04 0x32 0x04 0x45}
	uint8_t buffer[64] = {};
	intx::le::store(buffer, value);
	string result = "{";
	for (size_t i = 0; i < size; ++i)
	{
		result += fmt::format("0x{:x} ", buffer[i]);
	}
	result += "}";

	return result;
}


bool LldbAdapter::WriteRegister(const std::string& name, intx::uint512 value)
{
		SBThread thread = m_process.GetSelectedThread();
		if (!thread.IsValid())
			return false;

		size_t frameCount = thread.GetNumFrames();
		if (frameCount == 0)
			return false;

		SBFrame frame = thread.GetFrameAtIndex(0);
		if (!frame.IsValid())
			return false;

		SBValue reg = frame.FindRegister(name.c_str());
		if (!reg.IsValid())
			return false;

	//	An LLDB bug forces the use of a command rather than the above code via API. When one tries to update the pc
	//  value using the API, the GetInstructionOffset() function will still return the old value, making the current
	//  instruction highlight inaccurate.
	//	SBError error;
	//	bool ok = reg.SetValueFromCString(fmt::format("{}", value).c_str(), error);
	//	return ok && error.Success();

	auto command = fmt::format("reg write {} \"{}\"", name, RegisterValueToLLDBString(value, reg));
	auto result = InvokeBackendCommand(command);
	if ((result.rfind("error: ", 0) == 0))
		return false;

	return true;
}


DataBuffer LldbAdapter::ReadMemory(std::uintptr_t address, std::size_t size)
{
	if (!m_quitingMutex.try_lock())
		return DataBuffer{};

	auto buffer = new uint8_t[size];
	SBError error;
	size_t bytesRead = m_process.ReadMemory(address, buffer, size, error);
	DataBuffer result;
	if (bytesRead > 0 && error.Success())
	{
		result.Append(buffer, bytesRead);
	}
	delete[] buffer;
	m_quitingMutex.unlock();
	return result;
}


bool LldbAdapter::WriteMemory(std::uintptr_t address, const DataBuffer& buffer)
{
	if (!m_quitingMutex.try_lock())
		return false;

	SBError error;
	size_t bytesWritten = m_process.WriteMemory(address, buffer.GetData(), buffer.GetLength(), error);
	if ((bytesWritten == buffer.GetLength()) && error.Success())
	{
		m_quitingMutex.unlock();
		return true;
	}

	m_quitingMutex.unlock();
	return false;
}


// The largest gap we tolerate between two mapped segments that still belong to the *same* module.
// Every loader we support lays a module's own segments out within a few MB of one another, so a value
// well above that but below the shared-cache scatter (see below) cleanly separates the two; 64 MB
// leaves a wide margin on both sides (observed intra-module scatter on macOS is >= ~240 MB).
static constexpr uint64_t ModuleSegmentGapLimit = 0x4000000;


// Compute the size of a module as it is laid out in the target's address space, starting from the
// load address of the object-file header. `nextModuleBase` is the load base of the next module in the
// address space (or UINT64_MAX for the highest one).
//
// We cannot simply take the maximum end over every section. On macOS, dyld does not map system
// libraries as independent images: it groups the segments of *different* modules by type into the
// shared cache (all __TEXT together, all __DATA together, and a single combined __LINKEDIT shared by
// the whole cache). A given module's own segments are therefore scattered across gigabytes, and many
// modules point at the same ~600 MB __LINKEDIT. Taking the maximum section end would make almost
// every module span most of the shared cache and report an absurd size (or -1 once it overflowed the
// header base) -- issue #554.
//
// We keep the reported range to the part of the address space the module actually owns using two
// signals: (1) a module owns [base, nextModuleBase), so sections that map into a foreign shared-cache
// region above the next module are dropped; and (2) starting from the header we only extend the
// module through segments that stay contiguous with it, stopping at the first large jump (this also
// bounds the single highest module, which has no next base to clip against). On platforms without a
// shared cache (e.g. Linux) and for the main executable on macOS, a module's segments are contiguous,
// so this yields the true full extent; for shared-cache dylibs it yields the contiguous __TEXT range,
// which is what `image list`/`vmmap` report as the module's range.
static uint64_t GetModuleLoadedSize(SBModule& module, SBTarget& target, uint64_t base, uint64_t nextModuleBase)
{
	if (base == LLDB_INVALID_ADDRESS)
		return 0;

	// Collect the load ranges of all mapped sections. Sections that are not mapped into the process
	// (e.g. __PAGEZERO) report an invalid load address; sections at or above the next module belong to
	// a foreign shared-cache region. Both are skipped.
	std::vector<std::pair<uint64_t, uint64_t>> ranges;  // [start, end)
	const size_t numSections = module.GetNumSections();
	ranges.reserve(numSections);
	for (size_t i = 0; i < numSections; i++)
	{
		SBSection section = module.GetSectionAtIndex(i);
		uint64_t start = section.GetLoadAddress(target);
		if (start == LLDB_INVALID_ADDRESS || start >= nextModuleBase)
			continue;
		ranges.emplace_back(start, start + section.GetByteSize());
	}
	std::sort(ranges.begin(), ranges.end());

	uint64_t end = base;
	for (const auto& [start, sectionEnd] : ranges)
	{
		if (start > end + ModuleSegmentGapLimit)
			break;
		if (sectionEnd > end)
			end = sectionEnd;
	}
	return end - base;
}


std::vector<DebugModule> LldbAdapter::GetModuleList()
{
	std::vector<DebugModule> result;
	uint32_t numModules = m_target.GetNumModules();

	// First pass: collect the load base of every module so each module's extent can be clipped at the
	// start of the next module in the address space (see GetModuleLoadedSize).
	std::vector<uint64_t> bases;
	bases.reserve(numModules);
	for (uint32_t i = 0; i < numModules; i++)
	{
		SBModule module = m_target.GetModuleAtIndex(i);
		if (!module.IsValid())
			continue;
		uint64_t base = module.GetObjectFileHeaderAddress().GetLoadAddress(m_target);
		if (base != LLDB_INVALID_ADDRESS)
			bases.push_back(base);
	}
	std::sort(bases.begin(), bases.end());

	for (uint32_t i = 0; i < numModules; i++)
	{
		SBModule module = m_target.GetModuleAtIndex(i);
		if (!module.IsValid())
			continue;

		DebugModule m;
		SBFileSpec fileSpec = module.GetFileSpec();
		char path[1024];
		size_t len = fileSpec.GetPath(path, 1024);
		m.m_name = std::string(path, len);
		// SBFileSpec::GetFilename() can return NULL; constructing a std::string from a nullptr is undefined behavior
		if (const char* shortName = fileSpec.GetFilename())
			m.m_short_name = shortName;
		SBAddress headerAddress = module.GetObjectFileHeaderAddress();
		m.m_address = headerAddress.GetLoadAddress(m_target);

		uint64_t nextModuleBase = std::numeric_limits<uint64_t>::max();
		if (m.m_address != LLDB_INVALID_ADDRESS)
		{
			auto it = std::upper_bound(bases.begin(), bases.end(), m.m_address);
			if (it != bases.end())
				nextModuleBase = *it;
		}
		m.m_size = GetModuleLoadedSize(module, m_target, m.m_address, nextModuleBase);
		m.m_loaded = true;
		result.push_back(m);
	}
	return result;
}


std::vector<DebugMemoryRegion> LldbAdapter::GetMemoryMap()
{
	std::vector<DebugMemoryRegion> result;
	if (!m_process.IsValid())
		return result;

	SBMemoryRegionInfoList regions = m_process.GetMemoryRegions();
	SBMemoryRegionInfo region;
	for (uint32_t i = 0; i < regions.GetSize(); i++)
	{
		if (!regions.GetMemoryRegionAtIndex(i, region))
			continue;
		// The list also describes unmapped gaps between regions; skip those.
		if (!region.IsMapped())
			continue;

		uint64_t start = region.GetRegionBase();
		uint64_t end = region.GetRegionEnd();
		if (end <= start)
			continue;

		DebugMemoryRegion m;
		m.m_start = start;
		m.m_size = end - start;
		if (const char* name = region.GetName())
			m.m_name = name;
		m.m_read = region.IsReadable();
		m.m_write = region.IsWritable();
		m.m_execute = region.IsExecutable();
		// LLDB's SBMemoryRegionInfo does not expose shared/private mapping information.
		m.m_shared = false;
		result.push_back(m);
	}
	return result;
}


std::vector<DebugSymbol> LldbAdapter::GetSymbolsForModule(const DebugModule& module)
{
	std::vector<DebugSymbol> result;

	// Locate the SBModule that corresponds to the requested DebugModule. We match on the base file
	// name so that host/guest path differences (see DebugModule::IsSameBaseModule) do not matter.
	uint32_t numModules = m_target.GetNumModules();
	for (uint32_t i = 0; i < numModules; i++)
	{
		SBModule sbModule = m_target.GetModuleAtIndex(i);
		if (!sbModule.IsValid())
			continue;

		SBFileSpec fileSpec = sbModule.GetFileSpec();
		char path[1024];
		size_t len = fileSpec.GetPath(path, 1024);
		std::string modulePath(path, len);
		if (!module.IsSameBaseModule(modulePath))
			continue;

		size_t numSymbols = sbModule.GetNumSymbols();
		result.reserve(numSymbols);
		for (size_t j = 0; j < numSymbols; j++)
		{
			SBSymbol symbol = sbModule.GetSymbolAtIndex(j);
			if (!symbol.IsValid())
				continue;

			SymbolType type = symbol.GetType();
			bool isFunction;
			switch (type)
			{
				case eSymbolTypeCode:
				case eSymbolTypeResolver:
					isFunction = true;
					break;
				case eSymbolTypeData:
					isFunction = false;
					break;
				default:
					// Skip everything else (e.g. compile units, line entries, trampolines), which do not
					// correspond to a useful named address in the target.
					continue;
			}

			SBAddress startAddress = symbol.GetStartAddress();
			if (!startAddress.IsValid())
				continue;

			uint64_t address = startAddress.GetLoadAddress(m_target);
			if ((address == 0) || (address == LLDB_INVALID_ADDRESS))
				continue;

			const char* name = symbol.GetName();
			if ((name == nullptr) || (name[0] == '\0'))
				continue;

			std::string shortName = name;
			std::string fullName = module.m_short_name.empty() ? shortName : module.m_short_name + "!" + shortName;
			std::string rawName;
			if (const char* mangled = symbol.GetMangledName())
				rawName = mangled;
			if (rawName.empty())
				rawName = shortName;

			result.emplace_back(shortName, fullName, rawName, address, symbol.GetSize(), isFunction);
		}

		break;
	}

	return result;
}


std::string LldbAdapter::GetTargetArchitecture()
{
	SBPlatform platform = m_target.GetPlatform();
	//	"arm64-apple-macosx" ==> "arm64"
	const char* tripleStr = platform.GetTriple();
	if (tripleStr == nullptr)
		return "";

	std::string triple(tripleStr);
	auto position = triple.find('-');
	if (position == std::string::npos)
		return "";

	return triple.substr(0, position);
}


static DebugStopReason GetWindowsStopReasonFromExceptionDescription(const std::string exceptionString)
{
	//	example:
	//	exception string: Exception 0xc0000094 encountered at address 0x7ff7d2ec10dc
	//  0xc0000094 == EXCEPTION_INT_DIVIDE_BY_ZERO

#ifdef WIN32
	uint32_t exceptionCode = 0;
	if (auto pos = exceptionString.find(' '); pos != std::string::npos)
	{
		std::string exceptionCodeStr = exceptionString.substr(pos + 1);
		if (pos = exceptionCodeStr.find(' '); pos != std::string::npos)
		{
			exceptionCodeStr = exceptionCodeStr.substr(0, pos);
			exceptionCode = (uint32_t)strtoull(exceptionCodeStr.c_str(), nullptr, 16);
		}
	}

	if (exceptionCode == 0)
		return DebugStopReason::UnknownReason;

	switch ((DWORD)exceptionCode)
	{
	case EXCEPTION_INT_DIVIDE_BY_ZERO:
	case EXCEPTION_FLT_DIVIDE_BY_ZERO:
		return DebugStopReason::Calculation;
	case EXCEPTION_ACCESS_VIOLATION:
		return DebugStopReason::AccessViolation;
	case EXCEPTION_SINGLE_STEP:
		return DebugStopReason::SingleStep;
	case EXCEPTION_BREAKPOINT:
		return DebugStopReason::Breakpoint;
	default:
		break;
	}
#endif

	return DebugStopReason::UnknownReason;
}


static DebugStopReason GetUnixStopReasonFromExceptionDescription(const std::string exceptionString)
{
	// Right now, the only we to distinguish different kind of exceptions is to parse this.
	// The API fails to give the correct exception code (as well as the associated address).
	//  Examples:
	//	EXC_BAD_ACCESS (code=2, address=0x16fdff57c)
	//	EXC_ARITHMETIC (code=EXC_I386_DIV, subcode=0x0)
	//  The description is generated in StopInfoMachException::GetDescription()

	//	static std::unordered_map<std::uint64_t, DebugStopReason> metype_lookup =
	//	{
	//		{1, DebugStopReason::AccessViolation},
	//		{2, DebugStopReason::IllegalInstruction},
	//		{3, DebugStopReason::Calculation},
	//		{4, DebugStopReason::ExcEmulation},
	//		{5, DebugStopReason::ExcSoftware},
	//		{6, DebugStopReason::Breakpoint},
	//		{7, DebugStopReason::ExcSyscall},
	//		{8, DebugStopReason::ExcMachSyscall},
	//		{9, DebugStopReason::ExcRpcAlert},
	//		{10, DebugStopReason::ExcCrash}
	//	};

	static std::unordered_map<std::string, DebugStopReason> mestring_lookup = {
		{"EXC_BAD_ACCESS", DebugStopReason::AccessViolation},
		{"EXC_BAD_INSTRUCTION", DebugStopReason::IllegalInstruction}, {"EXC_ARITHMETIC", DebugStopReason::Calculation},
		{"EXC_EMULATION", DebugStopReason::ExcEmulation}, {"EXC_SOFTWARE", DebugStopReason::ExcSoftware},
		{"EXC_BREAKPOINT", DebugStopReason::Breakpoint}, {"EXC_SYSCALL", DebugStopReason::ExcSyscall},
		{"EXC_MACH_SYSCALL", DebugStopReason::ExcMachSyscall}, {"EXC_RPC_ALERT", DebugStopReason::ExcRpcAlert},
		{"EXC_CRASH", DebugStopReason::ExcCrash}};

	if (auto pos = exceptionString.find(' '); pos != std::string::npos)
	{
		std::string exceptionMame = exceptionString.substr(0, pos);
		auto iter = mestring_lookup.find(exceptionMame);
		if (iter != mestring_lookup.end())
			return iter->second;
	}

	return DebugStopReason::UnknownReason;
}


static DebugStopReason GetStopReasonFromLinuxSignal(uint64_t signal)
{
	static std::unordered_map<std::uint64_t, DebugStopReason> signal_lookup = {
		{1, DebugStopReason::SignalHup},
		{2, DebugStopReason::SignalInt},
		{3, DebugStopReason::SignalQuit},
		{4, DebugStopReason::IllegalInstruction},
		{5, DebugStopReason::SingleStep},
		{6, DebugStopReason::SignalAbrt},
		{7, DebugStopReason::SignalEmt},
		{8, DebugStopReason::SignalFpe},
		{9, DebugStopReason::SignalKill},
		{10, DebugStopReason::SignalBus},
		{11, DebugStopReason::SignalSegv},
		{12, DebugStopReason::SignalSys},
		{13, DebugStopReason::SignalPipe},
		{14, DebugStopReason::SignalAlrm},
		{15, DebugStopReason::SignalTerm},
		{16, DebugStopReason::SignalUrg},
		{17, DebugStopReason::SignalStop},
		{18, DebugStopReason::SignalTstp},
		{19, DebugStopReason::SignalCont},
		{20, DebugStopReason::SignalChld},
		{21, DebugStopReason::SignalTtin},
		{22, DebugStopReason::SignalTtou},
		{23, DebugStopReason::SignalIo},
		{24, DebugStopReason::SignalXcpu},
		{25, DebugStopReason::SignalXfsz},
		{26, DebugStopReason::SignalVtalrm},
		{27, DebugStopReason::SignalProf},
		{28, DebugStopReason::SignalWinch},
		{29, DebugStopReason::SignalInfo},
		{30, DebugStopReason::SignalUsr1},
		{31, DebugStopReason::SignalUsr2},
	};

	if (signal_lookup.find(signal) != signal_lookup.end())
	{
		return signal_lookup[signal];
	}

	return DebugStopReason::UnknownReason;
}


DebugStopReason LldbAdapter::StopReason()
{
	StateType state = m_process.GetState();
	if (state == lldb::eStateExited)
	{
		LogWarn("target exited");
		return DebugStopReason::ProcessExited;
	}

	if (state == lldb::eStateStopped)
	{
		// Check all threads to find a valid stop reason
		DebugStopReason reason = UnknownReason;
		size_t numThreads = m_process.GetNumThreads();
		for (size_t i = 0; i < numThreads; i++)
		{
			SBThread thread = m_process.GetThreadAtIndex(i);
			lldb::StopReason threadReason = thread.GetStopReason();
			if (threadReason == lldb::eStopReasonBreakpoint)
			{
				reason = DebugStopReason::Breakpoint;
			}
			else if (threadReason == lldb::eStopReasonSignal)
			{
				size_t dataCount = thread.GetStopReasonDataCount();
				if (dataCount > 0)
				{
					uint64_t signal = thread.GetStopReasonDataAtIndex(0);
					reason = GetStopReasonFromLinuxSignal(signal);
				}
			}
			else if (threadReason == lldb::eStopReasonException)
			{
				char buffer[1024];
				thread.GetStopDescription(buffer, 1024);
				std::string exceptionString(buffer);
				std::string triple = m_target.GetTriple();
				if (triple.find("windows") != std::string::npos)
				{
					reason = GetWindowsStopReasonFromExceptionDescription(exceptionString);
				}
				else
				{
					reason = GetUnixStopReasonFromExceptionDescription(exceptionString);
				}
			}
			else if (threadReason == lldb::eStopReasonPlanComplete)
			{
				// The last planned operation completed, nothing unexpected happened
				// Directly return DebugStopReason::SingleStep here. Because stepping (into/over) is the only way
				// that a lldb::eStopReasonPlanComplete could be triggered. The situation might change in the future
				reason = DebugStopReason::SingleStep;
			}

			if (reason != DebugStopReason::UnknownReason)
				return reason;
		}
	}
	return DebugStopReason::UnknownReason;
}


uint64_t LldbAdapter::ExitCode()
{
	if (m_process.GetState() != lldb::eStateExited)
		return -1;

	return m_process.GetExitStatus();
}


bool LldbAdapter::BreakInto()
{
	if ((m_process.GetState() != lldb::eStateRunning) && (m_process.GetState() != lldb::eStateStepping))
	{
		DebuggerEvent event;
		event.type = ErrorEventType;
		event.data.errorData.shortError = "pause failed";
		event.data.errorData.error = fmt::format("LLDB: pause failed, process state is not running");
		PostDebuggerEvent(event);
		return false;
	}

	//	Since we are in Sync mode, if we call m_process.Stop(), it will hang
	m_process.SendAsyncInterrupt();
	return true;
}


bool LldbAdapter::Go()
{
	if (m_process.GetState() != lldb::eStateStopped)
	{
		DebuggerEvent event;
		event.type = ErrorEventType;
		event.data.errorData.shortError = "Go failed";
		event.data.errorData.error = fmt::format("LLDB: go failed, process state is not stopped");
		PostDebuggerEvent(event);
		return false;
	}

#ifndef WIN32
	SBError error = m_process.Continue();
	if (!error.Success())
		return false;
#else
	InvokeBackendCommand("c");
#endif
	return true;
}


bool LldbAdapter::StepInto()
{
	if (m_process.GetState() != lldb::eStateStopped)
	{
		DebuggerEvent event;
		event.type = ErrorEventType;
		event.data.errorData.shortError = "step into failed";
		event.data.errorData.error = fmt::format("LLDB: step into failed, process state is not stopped");
		PostDebuggerEvent(event);
		return false;
	}

#ifndef WIN32
	SBThread thread = m_process.GetSelectedThread();
	if (!thread.IsValid())
	{
		DebuggerEvent event;
		event.type = ErrorEventType;
		event.data.errorData.shortError = "Step into failed";
		event.data.errorData.error = fmt::format("LLDB: step into failed, invalid thread");
		PostDebuggerEvent(event);
		return false;
	}

	SBError error;
	thread.StepInstruction(false, error);
	if (!error.Success())
	{
		DebuggerEvent event;
		event.type = ErrorEventType;
		event.data.errorData.shortError = "Step into failed";
		event.data.errorData.error =
			fmt::format("LLDB: step into failed {}", error.GetCString() ? error.GetCString() : "");
		PostDebuggerEvent(event);
		return false;
	}
#else
	InvokeBackendCommand("si");
#endif
	return true;
}


bool LldbAdapter::StepOver()
{
	if (m_process.GetState() != lldb::eStateStopped)
	{
		DebuggerEvent event;
		event.type = ErrorEventType;
		event.data.errorData.shortError = "Step over failed";
		event.data.errorData.error = fmt::format("LLDB: step over failed, process state is not stopped");
		PostDebuggerEvent(event);
		return false;
	}

#ifndef WIN32
	SBThread thread = m_process.GetSelectedThread();
	if (!thread.IsValid())
	{
		DebuggerEvent event;
		event.type = ErrorEventType;
		event.data.errorData.shortError = "Step over failed";
		event.data.errorData.error = fmt::format("LLDB: step over failed, invalid thread");
		PostDebuggerEvent(event);
		return false;
	}

	SBError error;
	thread.StepInstruction(true, error);
	if (!error.Success())
	{
		DebuggerEvent event;
		event.type = ErrorEventType;
		event.data.errorData.shortError = "Step over failed";
		event.data.errorData.error =
			fmt::format("LLDB: step over failed {}", error.GetCString() ? error.GetCString() : "");
		PostDebuggerEvent(event);
		return false;
	}
#else
	InvokeBackendCommand("ni");
#endif
	return true;
}


bool LldbAdapter::StepReturn()
{
	if (m_process.GetState() != lldb::eStateStopped)
	{
		DebuggerEvent event;
		event.type = ErrorEventType;
		event.data.errorData.shortError = "Step return failed";
		event.data.errorData.error = fmt::format("LLDB: step return failed, process state is not stopped");
		PostDebuggerEvent(event);
		return false;
	}

	//	The following method, calling StepOutOfFrame(), will receive an unexpected lldb::eStateRunning event when the
	//	operation failed, e.g., due to inability to place the breakpoint at the return address. This seems to be a LLDB
	//	bug. For now, we just run the `finish` command instead.

	//#ifndef WIN32
	//	SBThread thread = m_process.GetSelectedThread();
	//	if (!thread.IsValid())
	//		return DebugStopReason::InternalError;
	//
	//	size_t frameCount = thread.GetNumFrames();
	//	if (frameCount > 0)
	//	{
	//		SBFrame frame = thread.GetFrameAtIndex(0);
	//		SBError error;
	//		thread.StepOutOfFrame(frame, error);
	//		if (error.Fail())
	//			return DebugStopReason::InternalError;
	//	}
	//#else
	auto result = InvokeBackendCommand("finish");
	if (result.rfind("error: ", 0) == 0)
	{
		DebuggerEvent event;
		event.type = ErrorEventType;
		event.data.errorData.shortError = "Step return failed";
		event.data.errorData.error = fmt::format("LLDB: step return failed, {}", result);
		PostDebuggerEvent(event);
		return false;
	}

	//#endif
	return true;
}


std::string LldbAdapter::InvokeBackendCommand(const std::string& command)
{
	// Since the `kill` command can cause the target to quit, we must guard this function with the mutex as well
	std::unique_lock<std::mutex> lock(m_quitingMutex);

	SBCommandInterpreter interpreter = m_debugger.GetCommandInterpreter();
	SBCommandReturnObject commandResult;
	interpreter.HandleCommand(command.c_str(), commandResult);

	std::string result;
	if (commandResult.GetOutputSize() > 0)
		result += commandResult.GetOutput();

	if (commandResult.GetErrorSize() > 0)
		result += commandResult.GetError();

	return result;
}


uint64_t LldbAdapter::GetInstructionOffset()
{
	SBThread thread = m_process.GetSelectedThread();
	if (!thread.IsValid())
		return 0;

	uint64_t pc = 0;
	size_t frameCount = thread.GetNumFrames();
	if (frameCount > 0)
	{
		SBFrame frame = thread.GetFrameAtIndex(0);
		if (frame.IsValid())
			pc = frame.GetPC();
	}

	return pc;
}


uint64_t LldbAdapter::GetStackPointer()
{
	SBThread thread = m_process.GetSelectedThread();
	if (!thread.IsValid())
		return 0;

	uint64_t sp = 0;
	size_t frameCount = thread.GetNumFrames();
	if (frameCount > 0)
	{
		SBFrame frame = thread.GetFrameAtIndex(0);
		if (frame.IsValid())
			sp = frame.GetSP();
	}

	return sp;
}


bool LldbAdapter::SupportFeature(DebugAdapterCapacity feature)
{
	switch (feature)
	{
		case DebugAdapterSupportStepOver:
			return true;
		case DebugAdapterSupportModules:
			return true;
		case DebugAdapterSupportThreads:
			return true;
		case DebugAdapterSupportSymbols:
			return true;
		case DebugAdapterSupportTTD:
			return false;
		default:
			return false;
	}
}


static bool ThreadHasValidStopReason(SBThread thread)
{
	if (!thread.IsValid())
		return false;

	auto reason = thread.GetStopReason();
	if ((reason == eStopReasonInvalid) || (reason == eStopReasonNone) || (reason == eStopReasonThreadExiting))
		return false;

	return true;
}


void LldbAdapter::FixActiveThread()
{
	// If there are no more than one thread, we are done
	size_t threadCount = m_process.GetNumThreads();
	if (threadCount < 2)
		return;

	// If the active thread has a valid stop reason, we are done
	auto activeThread = m_process.GetSelectedThread();
	if (ThreadHasValidStopReason(activeThread))
		return;

	// Find the first thread that has a valid reason, and set it as the active thread
	for (size_t i = 0; i < threadCount; i++)
	{
		SBThread thread = m_process.GetThreadAtIndex(i);
		if (ThreadHasValidStopReason(thread))
		{
			if (m_process.SetSelectedThread(thread))
			{
				LogDebug("Active thread is overriden from 0x%" PRIx64 " to 0x%" PRIX64, activeThread.GetThreadID(),
					thread.GetThreadID());
				break;
			}
		}
	}
}


void LldbAdapter::EventListener()
{
	auto listener = m_debugger.GetListener();

	bool done = false;
	while (!done)
	{
		SBEvent event;
		if (!listener.WaitForEvent(1, event))
			continue;

		if (m_userRequestedQuit)
		{
			m_userRequestedQuit = false;
			break;
		}

		uint32_t event_type = event.GetType();
		if (lldb::SBProcess::EventIsProcessEvent(event))
		{
			SBProcess process = lldb::SBProcess::GetProcessFromEvent(event);
			if (event_type & lldb::SBProcess::eBroadcastBitStateChanged)
			{
				// This can solve the problem that if the user resumes/steps the target from the console,
				// the UI is not updated. However, in order to receive the eBroadcastBitStateChanged notification,
				// We need to turn on async mode, which requires other changes as well.

				StateType state = SBProcess::GetStateFromEvent(event);
				switch (state)
				{
				case lldb::eStateRunning:
				{
					DebuggerEvent dbgevt;
					dbgevt.type = ResumeEventType;
					PostDebuggerEvent(dbgevt);
					break;
				}
				// LLDB seems to always report eStateRunning instead of eStateStepping
				case lldb::eStateStepping:
				{
					DebuggerEvent dbgevt;
					dbgevt.type = StepIntoEventType;
					PostDebuggerEvent(dbgevt);
					break;
				}
				case lldb::eStateStopped:
				{
					FixActiveThread();

					// Apply deferred hardware breakpoints on first stop
					// See ApplyBreakpoints() for detailed explanation of why this is necessary
					if (m_needsHardwareBreakpointReapplication)
					{
						for (const auto& hwbp : m_deferredHardwareBreakpoints)
						{
							// Apply the hardware breakpoint now that process is running and stopped
							// Check addressing mode and call appropriate variant
							if (hwbp.isRelative)
							{
								AddHardwareBreakpoint(hwbp.location, hwbp.type, hwbp.size);
							}
							else
							{
								AddHardwareBreakpoint(hwbp.address, hwbp.type, hwbp.size);
							}
						}
						m_deferredHardwareBreakpoints.clear();
						m_needsHardwareBreakpointReapplication = false;
					}

					DebuggerEvent dbgevt;
					dbgevt.type = AdapterStoppedEventType;
					// LLDB sometimes fails to update the process status when it is already sending eStateStopped event.
					// When we restart the process, the target will appear to have exited
					auto reason = StopReason();
					if (reason == ProcessExited)
						reason = UnknownReason;
					dbgevt.data.targetStoppedData.reason = reason;
					PostDebuggerEvent(dbgevt);
					break;
				}
				case lldb::eStateExited:
				{
					done = true;
					m_targetActive = false;
					DebuggerEvent dbgevt;
					dbgevt.type = TargetExitedEventType;
					dbgevt.data.exitData.exitCode = ExitCode();
					PostDebuggerEvent(dbgevt);
					break;
				}
				case lldb::eStateDetached:
				{
					done = true;
					m_targetActive = false;
					DebuggerEvent dbgevt;
					dbgevt.type = DetachedEventType;
					PostDebuggerEvent(dbgevt);
					break;
				}
				default:
					break;
				}
			}
			else if ((event_type & lldb::SBProcess::eBroadcastBitSTDOUT)
				|| (event_type & lldb::SBProcess::eBroadcastBitSTDERR))
			{
				char buffer[1024];
				size_t count = 0;
				std::string output {};
				// TODO: we should differentiate stdout and stderr
				while ((count = process.GetSTDOUT(buffer, 1024)) > 0)
					output += std::string(buffer, count);

				DebuggerEvent event;
				event.type = StdoutMessageEventType;
				event.data.messageData.message = output;
				PostDebuggerEvent(event);

				output.clear();
				while ((count = process.GetSTDERR(buffer, 1024)) > 0)
					output += std::string(buffer, count);

				event.type = StdoutMessageEventType;
				event.data.messageData.message = output;
				PostDebuggerEvent(event);
			}
		}
		else if (lldb::SBTarget::EventIsTargetEvent(event))
		{
			SBTarget target = lldb::SBTarget::GetTargetFromEvent(event);
			if (event_type & lldb::SBTarget::eBroadcastBitModulesLoaded)
			{
				[[maybe_unused]] size_t numModules = SBTarget::GetNumModulesFromEvent(event);
			}
		}
		else if (lldb::SBBreakpoint::EventIsBreakpointEvent(event))
		{
			if (event_type & lldb::SBTarget::eBroadcastBitBreakpointChanged)
			{
				auto bpEventType = lldb::SBBreakpoint::GetBreakpointEventTypeFromEvent(event);
				auto bp = lldb::SBBreakpoint::GetBreakpointFromEvent(event);
				for (size_t i = 0; i < bp.GetNumLocations(); i++)
				{
					if (bpEventType == lldb::eBreakpointEventTypeAdded)
					{
						auto location = bp.GetLocationAtIndex((uint32_t)i);
						auto address = location.GetAddress();
						auto module = address.GetModule();
						if (module.IsValid())
						{
							SBAddress headerAddress = module.GetObjectFileHeaderAddress();
							DebuggerEvent evt;
							evt.type = BreakpointChangedEvent;
							PostDebuggerEvent(evt);
						}
						else
						{
							DebuggerEvent evt;
							evt.type = BreakpointChangedEvent;
							PostDebuggerEvent(evt);
						}
					}
					else if (bpEventType == lldb::eBreakpointEventTypeRemoved)
					{
						auto location = bp.GetLocationAtIndex((uint32_t)i);
						auto address = location.GetAddress();
						auto module = address.GetModule();
						if (module.IsValid())
						{
							DebuggerEvent evt;
							evt.type = BreakpointChangedEvent;
							PostDebuggerEvent(evt);
						}
						else
						{
							DebuggerEvent evt;
							evt.type = BreakpointChangedEvent;
							PostDebuggerEvent(evt);
						}
					}
				}
			}
		}
		else if (lldb::SBCommandInterpreter::EventIsCommandInterpreterEvent(event))
		{
			LogDebug("command line interpreter event");
		}
		else if (lldb::SBThread::EventIsThreadEvent(event))
		{
			LogDebug("thread events");
		}
		else if (lldb::SBWatchpoint::EventIsWatchpointEvent(event))
		{
			LogDebug("watchpoint event");
		}
		else if (lldb::SBProcess::EventIsStructuredDataEvent(event))
		{
			LogDebug("structured data event");
		}
	}

	listener.Clear();
}


void LldbAdapter::WriteStdin(const std::string& msg)
{
	m_process.PutSTDIN(msg.c_str(), msg.length());
}


Ref<Metadata> LldbAdapter::GetProperty(const std::string& name)
{
	return nullptr;
}


bool LldbAdapter::SetProperty(const std::string& name, const Ref<Metadata>& value)
{
	return false;
}


bool LldbAdapter::ConnectToDebugServer(const std::string& server, std::uint32_t port)
{
	BNSettingsScope scope = SettingsResourceScope;
	auto data = GetData();
	auto adapterSettings = GetAdapterSettings();
	auto ipAddress = adapterSettings->Get<std::string>("debugServer.ipAddress", data, &scope);
	scope = SettingsResourceScope;
	auto serverPort = adapterSettings->Get<uint64_t>("debugServer.port", data, &scope);
	scope = SettingsResourceScope;
	auto platformStr = adapterSettings->Get<std::string>("debugServer.platform", data, &scope);
	scope = SettingsResourceScope;
	auto disableAutoInstall = adapterSettings->Get<bool>("debugServer.disableAutoInstall", data, &scope);

	m_debugger.SetCurrentPlatform(platformStr.c_str());
	auto platform = m_debugger.GetSelectedPlatform();
	auto connectionString = fmt::format("connect://{}:{}", ipAddress, serverPort);
	SBPlatformConnectOptions options(connectionString.c_str());
	auto error = platform.ConnectRemote(options);

	if (error.Success() && disableAutoInstall)
	{
		// Disable automatic binary installation during remote debugging
		// This prevents LLDB from deleting and re-uploading binaries, which can cause issues
		// when debugging on localhost or when the binary already exists on the remote system
		InvokeBackendCommand("settings set target.auto-install-main-executable false");
	}

	return error.Success();
}


bool LldbAdapter::DisconnectDebugServer()
{
	auto platform = m_debugger.GetSelectedPlatform();
	platform.DisconnectRemote();
	// Since connecting to a debug server will set the platform remote-xxxx, we must reset it to host
	// Otherwise, launching the target (on the host) would not work after disconnecting from a debug server.
	[[maybe_unused]] auto error = m_debugger.SetCurrentPlatform("host");
	return true;
}


Ref<Settings> LldbAdapter::GetAdapterSettings()
{
	return LldbAdapterType::GetAdapterSettings();
}


void LldbAdapter::GenerateDefaultAdapterSettings(BinaryView* data)
{
	auto adapterSettings = GetAdapterSettings();
	BNSettingsScope scope = SettingsResourceScope;
	auto executablePath = adapterSettings->Get<std::string>("launch.executablePath", data, &scope);
	// If the value is not loaded from the database, we need to populate it with a default value
	if (scope != SettingsResourceScope)
	{
		executablePath = data->GetFile()->GetOriginalFilename();
		adapterSettings->Set("launch.executablePath", executablePath, data, SettingsResourceScope);
	}

	scope = SettingsResourceScope;
	adapterSettings->Get<std::string>("common.inputFile", data, &scope);
	if (scope != SettingsResourceScope)
		adapterSettings->Set("common.inputFile", data->GetFile()->GetOriginalFilename(), data, SettingsResourceScope);

	scope = SettingsResourceScope;
	auto workingDirectory = adapterSettings->Get<std::string>("launch.workingDirectory", data, &scope);
	if (scope != SettingsResourceScope)
	{
		// This mitigates https://github.com/Vector35/debugger/issues/469. However, it is NOT a proper fix since the
		// debugger still will not be able to launch the target properly. We will need to deal with the charset issue
		// to get this really fixed.
		try
		{
			workingDirectory = filesystem::path(executablePath).parent_path().string();
		}
		catch (const exception&)
		{
			LogWarn("Cannot get the default working directory for the input file. "
					"There might be special characters in the file path. "
					"The debugger may not be able to launch the target correctly. "
					"You can try changing the file path to ASCII allow.");
		}
		adapterSettings->Set("launch.workingDirectory", workingDirectory, data, SettingsResourceScope);
	}

	std::vector<std::string> platforms;
	for (uint32_t i = 0; i < m_debugger.GetNumAvailablePlatforms(); i++)
	{
		auto platform = m_debugger.GetAvailablePlatformInfoAtIndex(i);
		auto nameData = platform.GetValueForKey("name");
		char name[1024];
		nameData.GetStringValue(name, 1024);
		platforms.emplace_back(name);
	}

	adapterSettings->UpdateProperty("debugServer.platform", "enum", platforms);

	auto platform = m_debugger.GetSelectedPlatform();
	// SBPlatform::GetName() can return NULL; constructing a std::string from a nullptr is undefined behavior
	const char* platformName = platform.GetName();
	adapterSettings->UpdateProperty("debugServer.platform", "default", platformName ? platformName : "");
}
