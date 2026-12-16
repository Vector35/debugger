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

#include "../debugadapter.h"
#include "../debugadaptertype.h"
#ifdef WIN32
	#pragma warning(push)
	#pragma warning(disable : 4251)
	#include "lldb/API/LLDB.h"
	#pragma warning(pop)
#else
	#include "lldb/API/LLDB.h"
#endif

namespace BinaryNinjaDebugger {
	class LldbAdapter : public DebugAdapter
	{
	private:
		lldb::SBDebugger m_debugger;
		lldb::SBTarget m_target;
		lldb::SBProcess m_process;

		bool m_targetActive;
		std::vector<ModuleNameAndOffset> m_pendingBreakpoints {};
		std::vector<PendingHardwareBreakpoint> m_pendingHardwareBreakpoints {};

		// LLDB IDs of the module+offset breakpoints in the current target. A breakpoint in a module that is not
		// loaded yet has no load address, so its ID is the only way to remove it.
		struct LocationBreakpoint
		{
			ModuleNameAndOffset location;
			bool hardware;
			lldb::break_id_t id;
		};
		std::vector<LocationBreakpoint> m_locationBreakpoints {};
		std::mutex m_locationBreakpointsMutex;

		// LLDB BUG WORKAROUND: Hardware breakpoints set before process starts often fail to work
		// We defer their application until the first stop event after launch/attach
		std::vector<PendingHardwareBreakpoint> m_deferredHardwareBreakpoints {};
		bool m_needsHardwareBreakpointReapplication = false;

		// Since when SBProcess::Kill() and SBProcess::ReadMemory() are called at the same time, LLDB will hang,
		// we must use this mutex to prevent the quit operation and read memory operation to happen at the same time.
		std::mutex m_quitingMutex;

		// To launch an ELF without dynamic loader, we must set `debugger.stopAtSystemEntryPoint`.
		// Otherwise, the process will run freely on its own and not stop.
		bool m_isElFWithoutDynamicLoader = false;
		bool IsELFWithoutDynamicLoader(BinaryView* data);

		bool CreateTarget(const std::string& file);

		bool m_userRequestedQuit = false;

		// Helper to resolve module+offset to absolute address
		// Returns true if the module was found in the loaded module list and address was resolved
		// Returns false if the module was not found (caller should fall back to module+offset handling)
		bool ResolveModuleAddress(const ModuleNameAndOffset& location, uint64_t& address);

		// The base of a module in its own file, which is what LLDB expects in `breakpoint set -s <module> -a`
		uint64_t GetModuleFileBase(const std::string& moduleName);

		// The only two places that create and delete module+offset breakpoints
		bool CreateLocationBreakpoint(const ModuleNameAndOffset& location, bool hardware);
		bool DeleteLocationBreakpoint(const ModuleNameAndOffset& location, bool hardware);

	public:
		LldbAdapter(BinaryView* data);
		virtual ~LldbAdapter();

		bool Execute(const std::string& path, const LaunchConfigurations& configs) override;

		bool ExecuteWithArgs(const std::string& path, const std::string& args, const std::string& workingDir,
			const LaunchConfigurations& configs) override;

		bool Attach(std::uint32_t pid) override;

		bool Connect(const std::string& server, std::uint32_t port) override;

		bool Detach() override;

		bool Quit() override;

		std::vector<DebugProcess> GetProcessList() override;

		std::uint32_t GetActivePID() override;

		std::vector<DebugThread> GetThreadList() override;

		DebugThread GetActiveThread() const override;

		uint32_t GetActiveThreadId() const override;

		bool SetActiveThread(const DebugThread& thread) override;

		bool SetActiveThreadId(std::uint32_t tid) override;

		bool SuspendThread(std::uint32_t tid) override;
		bool ResumeThread(std::uint32_t tid) override;

		std::vector<DebugFrame> GetFramesOfThread(uint32_t tid) override;

		DebugBreakpoint AddBreakpoint(const std::uintptr_t address, unsigned long breakpoint_type) override;

		virtual DebugBreakpoint AddBreakpoint(
			const ModuleNameAndOffset& location, unsigned long breakpoint_type = 0) override;

		bool RemoveBreakpoint(const DebugBreakpoint& breakpoint) override;

		virtual bool RemoveBreakpoint(const ModuleNameAndOffset& address) override;

		bool AddBreakpointByLocation(const ModuleNameAndOffset& location) override;
		bool RemoveBreakpointByLocation(const ModuleNameAndOffset& location) override;

		std::vector<DebugBreakpoint> GetBreakpointList() const override;

		// Hardware breakpoint and watchpoint support
		bool AddHardwareBreakpoint(uint64_t address, DebugBreakpointType type, size_t size = 1) override;
		bool RemoveHardwareBreakpoint(uint64_t address, DebugBreakpointType type, size_t size = 1) override;
		bool AddHardwareBreakpoint(const ModuleNameAndOffset& location, DebugBreakpointType type, size_t size = 1) override;
		bool RemoveHardwareBreakpoint(const ModuleNameAndOffset& location, DebugBreakpointType type, size_t size = 1) override;

		std::unordered_map<std::string, DebugRegister> ReadAllRegisters() override;

		DebugRegister ReadRegister(const std::string& reg) override;

		bool WriteRegister(const std::string& reg, intx::uint512 value) override;

		DataBuffer ReadMemory(std::uintptr_t address, std::size_t size) override;

		bool WriteMemory(std::uintptr_t address, const DataBuffer& buffer) override;

		std::vector<DebugModule> GetModuleList() override;

		std::vector<DebugMemoryRegion> GetMemoryMap() override;

		std::vector<DebugSymbol> GetSymbolsForModule(const DebugModule& module) override;

		std::string GetTargetArchitecture() override;

		DebugStopReason StopReason() override;

		uint64_t ExitCode() override;

		bool BreakInto() override;

		bool Go() override;

		bool StepInto() override;

		bool StepOver() override;

		bool StepReturn() override;

		std::string InvokeBackendCommand(const std::string& command) override;

		uint64_t GetInstructionOffset() override;

		uint64_t GetStackPointer() override;

		bool SupportFeature(DebugAdapterCapacity feature) override;

		void EventListener();

		void WriteStdin(const std::string& msg) override;

		void FixActiveThread();

		Ref<Metadata> GetProperty(const std::string& name) override;

		bool SetProperty(const std::string& name, const Ref<Metadata>& value) override;

		bool ConnectToDebugServer(const std::string& server, std::uint32_t port) override;

		bool DisconnectDebugServer() override;

		std::string m_processPlugin;

		void ApplyBreakpoints();

		void GenerateDefaultAdapterSettings(BinaryView* data);
		Ref<Settings> GetAdapterSettings() override;
	};

	class LldbAdapterType : public DebugAdapterType
	{
		static Ref<Settings> RegisterAdapterSettings();

	public:
		LldbAdapterType();
		virtual DebugAdapter* Create(BinaryNinja::BinaryView* data);
		virtual bool IsValidForData(BinaryNinja::BinaryView* data);
		virtual bool CanExecute(BinaryNinja::BinaryView* data);
		virtual bool CanConnect(BinaryNinja::BinaryView* data);
		static Ref<Settings> GetAdapterSettings();
	};


	void InitLldbAdapterType();
}  // namespace BinaryNinjaDebugger
