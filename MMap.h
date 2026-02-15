#pragma once
#include "QniqueMapper.hpp"
#include <tlhelp32.h>
#include <iostream>
#include <Psapi.h>
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)

namespace Process {

	// Required structures and enums
	typedef LONG NTSTATUS;
	typedef LONG KPRIORITY;

	typedef enum _KWAIT_REASON {
		Executive = 0,
		FreePage = 1,
		PageIn = 2,
		PoolAllocation = 3,
		DelayExecution = 4,
		Suspended = 5,
		UserRequest = 6,
		WrExecutive = 7,
		WrFreePage = 8,
		WrPageIn = 9,
		WrPoolAllocation = 10,
		WrDelayExecution = 11,
		WrSuspended = 12,
		WrUserRequest = 13,
		WrEventPair = 14,
		WrQueue = 15,
		WrLpcReceive = 16,
		WrLpcReply = 17,
		WrVirtualMemory = 18,
		WrPageOut = 19,
		MaximumWaitReason = 20
	} KWAIT_REASON;

	typedef enum _KTHREAD_STATE {
		Initialized = 0,
		Ready = 1,
		Running = 2,
		Standby = 3,
		Terminated = 4,
		Waiting = 5,
		Transition = 6,
		DeferredReady = 7
	} KTHREAD_STATE;

	typedef struct _CLIENT_ID {
		PVOID UniqueProcess;
		PVOID UniqueThread;
	} CLIENT_ID;

	typedef struct _SYSTEM_THREAD_INFORMATION {
		LARGE_INTEGER KernelTime;
		LARGE_INTEGER UserTime;
		LARGE_INTEGER CreateTime;
		ULONG WaitTime;
		PVOID StartAddress;
		CLIENT_ID ClientId;
		KPRIORITY Priority;
		LONG BasePriority;
		ULONG ContextSwitches;
		KTHREAD_STATE ThreadState;
		KWAIT_REASON WaitReason;
	} SYSTEM_THREAD_INFORMATION, * PSYSTEM_THREAD_INFORMATION;

	typedef struct _SYSTEM_PROCESS_INFORMATION {
		ULONG NextEntryOffset;
		ULONG NumberOfThreads;
		BYTE Reserved1[48];
		PVOID Reserved2[3];
		HANDLE UniqueProcessId;
		PVOID Reserved3;
		ULONG HandleCount;
		BYTE Reserved4[4];
		PVOID Reserved5[11];
		SIZE_T PeakPagefileUsage;
		SIZE_T PrivatePageCount;
		LARGE_INTEGER Reserved6[6];
		SYSTEM_THREAD_INFORMATION Threads[1];
	} SYSTEM_PROCESS_INFORMATION, * PSYSTEM_PROCESS_INFORMATION;

	typedef NTSTATUS(WINAPI* PNtQuerySystemInformation)(
		ULONG SystemInformationClass,
		PVOID SystemInformation,
		ULONG SystemInformationLength,
		PULONG ReturnLength
		);

	// Check if thread is in alertable wait state
	BOOL IsThreadAlertable(DWORD dwProcessId, DWORD dwThreadId) {
		HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
		if (!hNtdll) return FALSE;

		PNtQuerySystemInformation NtQuerySystemInformation =
			(PNtQuerySystemInformation)GetProcAddress(hNtdll, "NtQuerySystemInformation");

		if (!NtQuerySystemInformation) return FALSE;

		ULONG bufferSize = 1024 * 1024; // 1MB buffer
		PVOID buffer = malloc(bufferSize);
		if (!buffer) return FALSE;

		NTSTATUS status = NtQuerySystemInformation(5, buffer, bufferSize, NULL); // SystemProcessInformation = 5

		if (status != 0) {
			free(buffer);
			return FALSE;
		}

		PSYSTEM_PROCESS_INFORMATION processInfo = (PSYSTEM_PROCESS_INFORMATION)buffer;
		BOOL isAlertable = FALSE;

		while (TRUE) {
			if ((DWORD)(ULONG_PTR)processInfo->UniqueProcessId == dwProcessId) {
				// Found our process, now check threads
				for (ULONG i = 0; i < processInfo->NumberOfThreads; i++) {
					DWORD tid = (DWORD)(ULONG_PTR)processInfo->Threads[i].ClientId.UniqueThread;

					if (tid == dwThreadId) {
						KTHREAD_STATE state = processInfo->Threads[i].ThreadState;
						KWAIT_REASON reason = processInfo->Threads[i].WaitReason;
						if (state == Waiting) {
							if (reason == WrQueue) {
								isAlertable = TRUE;
							}
						}
						break;
					}
				}
				break;
			}

			if (processInfo->NextEntryOffset == 0) break;
			processInfo = (PSYSTEM_PROCESS_INFORMATION)((BYTE*)processInfo + processInfo->NextEntryOffset);
		}

		free(buffer);
		return isAlertable;
	}

#pragma runtime_checks("", off)
#pragma optimize("", off)
#pragma code_seg(".text")

struct APCData {
	HMODULE(WINAPI* pLoadLibraryA)(LPCSTR);
	FARPROC(WINAPI* pGetProcAddress)(HMODULE, LPCSTR);

	BOOL executed;

	BYTE* imageBase;
	HINSTANCE loadedModule;
	DWORD reasonParam;
	LPVOID reservedParam;

	char user32Name[16];
	char EntryPoint[16];
};

__declspec(noinline) VOID CALLBACK APCFunction(ULONG_PTR dwParam)
{
	APCData* data = (APCData*)dwParam;

	if (!data || !data->pLoadLibraryA || !data->pGetProcAddress) {
		data->loadedModule = (HINSTANCE)0x404040;
		return;
	}

	if (data->executed) {
		return;
	}

	HMODULE hUser32 = data->pLoadLibraryA(data->user32Name);
	if (!hUser32) {
		return;
	}

	data->executed = true;
	

	
	BYTE* imageBase = data->imageBase;
	if (!imageBase) {
		return;
	}

	IMAGE_DOS_HEADER* dosHeader = (IMAGE_DOS_HEADER*)imageBase;
	if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
		return;
	}

	IMAGE_NT_HEADERS* ntHeaders = (IMAGE_NT_HEADERS*)(imageBase + dosHeader->e_lfanew);
	if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) {
		return;
	}
	
	IMAGE_OPTIONAL_HEADER* optionalHeader = &ntHeaders->OptionalHeader;

	uintptr_t delta = (uintptr_t)imageBase - (uintptr_t)optionalHeader->ImageBase;
	if (delta != 0) {
		IMAGE_DATA_DIRECTORY* relocDir = &optionalHeader->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
		if (relocDir->Size > 0 && relocDir->VirtualAddress > 0) {
			IMAGE_BASE_RELOCATION* relocBlock = (IMAGE_BASE_RELOCATION*)(imageBase + relocDir->VirtualAddress);
			IMAGE_BASE_RELOCATION* relocEnd = (IMAGE_BASE_RELOCATION*)((BYTE*)relocBlock + relocDir->Size);

			while (relocBlock < relocEnd && relocBlock->SizeOfBlock > 0) {
				DWORD entryCount = (relocBlock->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
				WORD* relocInfo = (WORD*)((BYTE*)relocBlock + sizeof(IMAGE_BASE_RELOCATION));

				for (DWORD i = 0; i < entryCount; i++) {
					if ((relocInfo[i] >> 12) == IMAGE_REL_BASED_HIGHLOW) {
						DWORD* patchAddr = (DWORD*)(imageBase + relocBlock->VirtualAddress + (relocInfo[i] & 0xFFF));
						*patchAddr += (DWORD)delta;
					}
#ifdef _WIN64
					else if ((relocInfo[i] >> 12) == IMAGE_REL_BASED_DIR64) {
						ULONGLONG* patchAddr = (ULONGLONG*)(imageBase + relocBlock->VirtualAddress + (relocInfo[i] & 0xFFF));
						*patchAddr += delta;
					}
#endif
				}

				relocBlock = (IMAGE_BASE_RELOCATION*)((BYTE*)relocBlock + relocBlock->SizeOfBlock);
			}
		}
	}

	IMAGE_DATA_DIRECTORY* importDir = &optionalHeader->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
	if (importDir->Size > 0 && importDir->VirtualAddress > 0) {
		IMAGE_IMPORT_DESCRIPTOR* importDesc = (IMAGE_IMPORT_DESCRIPTOR*)(imageBase + importDir->VirtualAddress);

		while (importDesc->Name) {
			char* moduleName = (char*)(imageBase + importDesc->Name);
			HMODULE hModule = data->pLoadLibraryA(moduleName);

			if (hModule) {
				ULONG_PTR* thunk = (ULONG_PTR*)(imageBase + importDesc->FirstThunk);
				ULONG_PTR* origThunk = importDesc->OriginalFirstThunk ?
					(ULONG_PTR*)(imageBase + importDesc->OriginalFirstThunk) : thunk;

				while (*origThunk) {
					if (IMAGE_SNAP_BY_ORDINAL(*origThunk)) {
						*thunk = (ULONG_PTR)data->pGetProcAddress(hModule, (LPCSTR)(*origThunk & 0xFFFF));
					}
					else {
						IMAGE_IMPORT_BY_NAME* importByName = (IMAGE_IMPORT_BY_NAME*)(imageBase + *origThunk);
						*thunk = (ULONG_PTR)data->pGetProcAddress(hModule, importByName->Name);
					}

					if (!*thunk) break;

					thunk++;
					origThunk++;
				}
			}

			importDesc++;
		}
	}


	IMAGE_DATA_DIRECTORY* tlsDir = &optionalHeader->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
	if (tlsDir->Size > 0 && tlsDir->VirtualAddress > 0) {
		IMAGE_TLS_DIRECTORY* tlsDirectory = (IMAGE_TLS_DIRECTORY*)(imageBase + tlsDir->VirtualAddress);

		if (tlsDirectory->AddressOfCallBacks) {
			PIMAGE_TLS_CALLBACK* callback = (PIMAGE_TLS_CALLBACK*)tlsDirectory->AddressOfCallBacks;

			while (*callback) {
				__try {
					(*callback)(imageBase, DLL_PROCESS_ATTACH, NULL);
				}
				__except (EXCEPTION_EXECUTE_HANDLER) {
				}
				callback++;
			}
		}
	}

	IMAGE_DATA_DIRECTORY* exportDir = &optionalHeader->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
	if (exportDir->Size > 0 && exportDir->VirtualAddress > 0) {
		IMAGE_EXPORT_DIRECTORY* exportDirectory = (IMAGE_EXPORT_DIRECTORY*)(imageBase + exportDir->VirtualAddress);

		auto* names =
			(DWORD*)(imageBase + exportDirectory->AddressOfNames);
		auto* ordinals =
			(WORD*)(imageBase + exportDirectory->AddressOfNameOrdinals);

		auto* functions =
			(DWORD*)(imageBase + exportDirectory->AddressOfFunctions);

		for (DWORD i = 0; i < exportDirectory->NumberOfNames; i++)
		{
			/*const char* name =
				(const char*)(imageBase + names[i]);*/

			WORD ordinal = ordinals[i];
			DWORD funcRva = functions[ordinal];

			void* EntryAddr = imageBase + funcRva;

			if (EntryAddr) {
				using EntryFn = void(*)();
				EntryFn entry = (EntryFn)EntryAddr;
				entry();
			}
			
			
		}


	}

	
	/*if (optionalHeader->AddressOfEntryPoint) {

		typedef BOOL(WINAPI* DllMain)(HINSTANCE, DWORD, LPVOID);
		auto entryPoint = (DllMain)((LPBYTE)imageBase +
			optionalHeader->AddressOfEntryPoint);
		if (entryPoint) {
			entryPoint((HINSTANCE)nullptr, DLL_PROCESS_ATTACH, nullptr);
		}
	}*/

	data->loadedModule = (HINSTANCE)imageBase;
}

__declspec(noinline) void APCFunctionEnd() {}

#pragma code_seg()
#pragma optimize("", on)
#pragma runtime_checks("", restore)


	QniqueMapper::QniqueMapper(ProcessContext& Ctx, PVOID Image)
		: _pCtx(Ctx), _DllImage(Image) {
	}

	QniqueMapper::~QniqueMapper() {
		Close();
	}


	PIMAGE_NT_HEADERS ParseNtHeaders(PVOID Base)
	{
		if (!Base) return nullptr;


		auto pDos = reinterpret_cast<PIMAGE_DOS_HEADER>(Base);
		if (pDos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
		if (pDos->e_lfanew <= 0 || pDos->e_lfanew >= 0xF0000000) return nullptr;

		auto pNt = reinterpret_cast<PIMAGE_NT_HEADERS>(
			reinterpret_cast<BYTE*>(Base) + pDos->e_lfanew
			);

		if (pNt->Signature != IMAGE_NT_SIGNATURE) return nullptr;
		return pNt;
	}

	VOID
		GetProcessIdAndThreadIdFromWindowClass(
			LPCSTR WindowClassName,
			PDWORD pProcessId,
			PDWORD pThreadId
		) {
		*pProcessId = 0;
		while (!*pProcessId) {
			*pThreadId = GetWindowThreadProcessId(FindWindowA(WindowClassName, NULL), pProcessId);
			Sleep(20);
		}
	}

	std::vector<ULONG>
		WalkProcessThreads(
			ULONG ProcessId
		) {
		std::vector<ULONG> ThreadIds{};
		THREADENTRY32 TE32;

		HANDLE Handle = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
		if (Handle == INVALID_HANDLE_VALUE) {
			return {};
		}

		TE32.dwSize = sizeof(THREADENTRY32);
		if (!Thread32First(Handle, &TE32)) {
			CloseHandle(Handle);
			return {};
		}

		do {
			if (TE32.th32OwnerProcessID == ProcessId) {
				ThreadIds.push_back(TE32.th32ThreadID);
			}
		} while (Thread32Next(Handle, &TE32));

		CloseHandle(Handle);
		return ThreadIds;
	}

	DWORD GetSectionProtection(DWORD characteristics) {
		DWORD protection = 0;

		// Check execute, read, write flags
		BOOL isExecutable = (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
		BOOL isReadable = (characteristics & IMAGE_SCN_MEM_READ) != 0;
		BOOL isWritable = (characteristics & IMAGE_SCN_MEM_WRITE) != 0;

		// Windows loader logic for section protection
		if (!isExecutable && !isReadable && !isWritable) {
			protection = PAGE_NOACCESS;
		}
		else if (isExecutable && !isReadable && !isWritable) {
			protection = PAGE_EXECUTE;
		}
		else if (isExecutable && isReadable && !isWritable) {
			protection = PAGE_EXECUTE_READ;
		}
		else if (isExecutable && isReadable && isWritable) {
			protection = PAGE_EXECUTE_READWRITE;
		}
		else if (isExecutable && !isReadable && isWritable) {
			protection = PAGE_EXECUTE_WRITECOPY;
		}
		else if (!isExecutable && isReadable && !isWritable) {
			protection = PAGE_READONLY;
		}
		else if (!isExecutable && isReadable && isWritable) {
			protection = PAGE_READWRITE;
		}
		else if (!isExecutable && !isReadable && isWritable) {
			protection = PAGE_WRITECOPY;
		}

		// Handle copy-on-write flag
		if (characteristics & IMAGE_SCN_MEM_NOT_CACHED) {
			protection |= PAGE_NOCACHE;
		}

		return protection;
	}

	void PrintProtection(DWORD prot) {
		static const std::pair<DWORD, const char*> protections[] = {
			{PAGE_NOACCESS, "NOACCESS"},
			{PAGE_READONLY, "READONLY"},
			{PAGE_READWRITE, "READWRITE"},
			{PAGE_WRITECOPY, "WRITECOPY"},
			{PAGE_EXECUTE, "EXECUTE"},
			{PAGE_EXECUTE_READ, "EXECUTE_READ"},
			{PAGE_EXECUTE_READWRITE, "EXECUTE_READWRITE"},
			{PAGE_EXECUTE_WRITECOPY, "EXECUTE_WRITECOPY"},
			{PAGE_GUARD, "GUARD"},
			{PAGE_NOCACHE, "NOCACHE"},
			{PAGE_WRITECOMBINE, "WRITECOMBINE"}
		};

		for (auto& p : protections) {
			if (prot & p.first) {
				printf("%s ", p.second);
			}
		}
		printf("\n");
	}


	void DebugMemoryProtection(HANDLE hProcess, PVOID address) {
		MEMORY_BASIC_INFORMATION mbi = { 0 };
		if (VirtualQueryEx(hProcess, address, &mbi, sizeof(mbi))) {
			printf("=== Memory Protection Info ===\n");
			printf("BaseAddress:      0x%p\n", mbi.BaseAddress);
			printf("AllocationBase:   0x%p\n", mbi.AllocationBase);
			printf("AllocationProtect:0x%08X = ", mbi.AllocationProtect);
			PrintProtection(mbi.AllocationProtect);

			printf("RegionSize:       0x%zX bytes\n", mbi.RegionSize);
			printf("State:            0x%X ", mbi.State);
			if (mbi.State & MEM_COMMIT) printf("(COMMITTED) ");
			if (mbi.State & MEM_RESERVE) printf("(RESERVED) ");
			if (mbi.State & MEM_FREE) printf("(FREE) ");
			printf("\n");

			printf("Protect:          0x%08X = ", mbi.Protect);
			PrintProtection(mbi.Protect);

			printf("Type:             0x%X ", mbi.Type);
			if (mbi.Type & MEM_IMAGE) printf("(IMAGE) ");
			if (mbi.Type & MEM_MAPPED) printf("(MAPPED) ");
			if (mbi.Type & MEM_PRIVATE) printf("(PRIVATE) ");
			printf("\n");
		}
	}

	PVOID GetPageAlignedAddress(PVOID address) {
		SYSTEM_INFO si;
		GetSystemInfo(&si);
		return (PVOID)((ULONG_PTR)address & ~((ULONG_PTR)si.dwPageSize - 1));
	}

	SIZE_T GetPageAlignedSize(PVOID address, SIZE_T size) {
		SYSTEM_INFO si;
		GetSystemInfo(&si);
		ULONG_PTR start = (ULONG_PTR)address;
		ULONG_PTR end = start + size;
		ULONG_PTR alignedStart = start & ~((ULONG_PTR)si.dwPageSize - 1);
		ULONG_PTR alignedEnd = (end + si.dwPageSize - 1) & ~((ULONG_PTR)si.dwPageSize - 1);
		return (SIZE_T)(alignedEnd - alignedStart);
	}
	void PrintSectionHeaderInfo(PIMAGE_SECTION_HEADER sec)
	{
		char name[9] = { 0 };
		memcpy(name, sec->Name, 8);

		printf("====================================\n");
		printf("Section Name        : %s\n", name);
		printf("Virtual Size        : 0x%08X\n", sec->Misc.VirtualSize);
		printf("Virtual Address     : 0x%08X\n", sec->VirtualAddress);
		printf("Raw Data Size       : 0x%08X\n", sec->SizeOfRawData);
		printf("Raw Data Pointer    : 0x%08X\n", sec->PointerToRawData);
		printf("Relocations Ptr     : 0x%08X\n", sec->PointerToRelocations);
		printf("Line Numbers Ptr    : 0x%08X\n", sec->PointerToLinenumbers);
		printf("Relocation Count    : %u\n", sec->NumberOfRelocations);
		printf("Line Number Count   : %u\n", sec->NumberOfLinenumbers);
		printf("Characteristics     : 0x%08X\n", sec->Characteristics);

		printf("  [FLAGS]\n");
		if (sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) printf("   - EXECUTE\n");
		if (sec->Characteristics & IMAGE_SCN_MEM_READ)    printf("   - READ\n");
		if (sec->Characteristics & IMAGE_SCN_MEM_WRITE)   printf("   - WRITE\n");
		if (sec->Characteristics & IMAGE_SCN_CNT_CODE)    printf("   - CODE\n");
		if (sec->Characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA)
			printf("   - INIT DATA\n");
		if (sec->Characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA)
			printf("   - BSS / UNINIT DATA\n");

		printf("====================================\n\n");
	}

	BOOL QniqueMapper::Map() {
		if (!_pCtx.Valid())
			return FALSE;

		PVOID DllImage = _DllImage;
		if (!DllImage) {
			return FALSE;
		}


		PIMAGE_NT_HEADERS NtHeader = ParseNtHeaders(DllImage);
		if (!NtHeader) return FALSE;

		SIZE_T ImageSize = NtHeader->OptionalHeader.SizeOfImage;
		if (ImageSize == 0 || ImageSize > 0x80000000) return FALSE;

		SIZE_T minPadding = 0x1000;
		SIZE_T maxPadding = 0x8000; 
		SIZE_T numSteps = (maxPadding - minPadding) / 0x1000 + 1;

		SIZE_T PaddingBefore = minPadding * (rand() % numSteps + 1);
		SIZE_T PaddingAfter = minPadding * (rand() % numSteps + 1);

		SIZE_T AllocateDataSize = sizeof(APCData);
		AllocateDataSize = (AllocateDataSize + 0xFFF) & ~0xFFF;
		if (AllocateDataSize < 0x1000)
			AllocateDataSize = 0x1000;

		SIZE_T AllocateStubSize = (SIZE_T)((BYTE*)APCFunctionEnd - (BYTE*)APCFunction);
		AllocateStubSize = (AllocateStubSize + 0xFFF) & ~0xFFF;

		SIZE_T AllocateSize = PaddingBefore + ImageSize + PaddingAfter + AllocateDataSize + AllocateStubSize;

		PVOID AllocateBase = nullptr;
		if (!_pCtx.Alloc(&AllocateBase, AllocateSize))
			return FALSE;
		
		DWORD oldProt;
		_pCtx.Prot(AllocateBase, AllocateSize, PAGE_READONLY, &oldProt);

		PVOID ImageBase = (BYTE*)AllocateBase + PaddingBefore;
		_pCtx.Prot(ImageBase, ImageSize, PAGE_READWRITE, &oldProt);

		// Write headers
		SIZE_T HeadersSize = NtHeader->OptionalHeader.SizeOfHeaders;
		_pCtx.Write(ImageBase, DllImage, HeadersSize);

		// Write sections
		PIMAGE_SECTION_HEADER SectionHeader = IMAGE_FIRST_SECTION(NtHeader);
		for (int i = 0; i < NtHeader->FileHeader.NumberOfSections; i++, SectionHeader++) {
			if (SectionHeader->SizeOfRawData > 0) {
				LPVOID destAddress = (LPBYTE)ImageBase + SectionHeader->VirtualAddress;
				LPVOID srcAddress = (LPBYTE)DllImage + SectionHeader->PointerToRawData;

				if (!_pCtx.Write(destAddress, srcAddress, SectionHeader->SizeOfRawData)) {
					return FALSE;
				}
			}
		}

		// (Risk Crash) Before Call Entry Point Set proper protection for each section
		SectionHeader = IMAGE_FIRST_SECTION(NtHeader);
		for (WORD SectionCount = 0; SectionCount < NtHeader->FileHeader.NumberOfSections; SectionCount++, SectionHeader++) {
			if (SectionHeader->Misc.VirtualSize) {
				PVOID sectionAddr = (PVOID)((ULONGLONG)ImageBase + SectionHeader->VirtualAddress);
				DWORD newProt = GetSectionProtection(SectionHeader->Characteristics);

				char secName[9] = { 0 };
				memcpy(secName, SectionHeader->Name, 8);
				if (strcmp(secName, ".rdata") == 0) {
					newProt = PAGE_EXECUTE_READWRITE;
				}

				_pCtx.Prot(sectionAddr, SectionHeader->Misc.VirtualSize, newProt, &oldProt);
				
			}
		}




		APCData data = { 0 };
		data.pLoadLibraryA = LoadLibraryA;
		data.pGetProcAddress = GetProcAddress;
		data.executed = FALSE;
		data.imageBase = (BYTE*)ImageBase;
		data.reasonParam = DLL_PROCESS_ATTACH;
		data.reservedParam = nullptr;
		strcpy_s(data.user32Name, "user32.dll");
		strcpy_s(data.EntryPoint, "EntryPoint");
		// APC Data
		PVOID RemoteMainData = (BYTE*)AllocateBase + PaddingBefore + ImageSize + PaddingAfter;
		_pCtx.Prot(RemoteMainData, AllocateDataSize, PAGE_READWRITE, &oldProt);

		if (!_pCtx.Write(RemoteMainData, &data, sizeof(APCData))) {
			return FALSE;
		}

		// APC Stub
		PVOID RemoteCallbackStub = (BYTE*)AllocateBase + PaddingBefore + ImageSize + PaddingAfter + AllocateDataSize;
		_pCtx.Prot(RemoteCallbackStub, AllocateStubSize, PAGE_READWRITE, &oldProt);

		if (!_pCtx.Write(RemoteCallbackStub, (LPVOID)APCFunction, AllocateStubSize)) {
			return FALSE;
		}

		/*PVOID AddressOfEntryPoint = (PVOID)((BYTE*)ImageBase + NtHeader->OptionalHeader.AddressOfEntryPoint);

		PVOID PageAddressPageOfEntryPoint = GetPageAlignedAddress(AddressOfEntryPoint);
		SIZE_T PageSizePageOfEntryPoint = GetPageAlignedSize(AddressOfEntryPoint, 0x1000);

		DWORD OriginalEntryPointProt = 0;
		_pCtx.Prot(PageAddressPageOfEntryPoint, PageSizePageOfEntryPoint, PAGE_EXECUTE_READWRITE, &OriginalEntryPointProt);*/

		HANDLE hProcess = _pCtx.GetHandle();

		HANDLE hThreadSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
		if (hThreadSnap == INVALID_HANDLE_VALUE) {
			return FALSE;
		}

		THREADENTRY32 te32;
		te32.dwSize = sizeof(THREADENTRY32);
		int queued = 0;

		if (Thread32First(hThreadSnap, &te32)) {
			do {
				if (te32.th32OwnerProcessID == _pCtx.Id()) {
					HANDLE hThread = OpenThread(THREAD_QUERY_INFORMATION | THREAD_SET_CONTEXT, FALSE, te32.th32ThreadID);

					if (hThread != NULL) {
				
						if (IsThreadAlertable(te32.th32OwnerProcessID, te32.th32ThreadID)) {
							_pCtx.Prot(RemoteCallbackStub, AllocateStubSize, PAGE_EXECUTE_READWRITE, &oldProt);

							if (QueueUserAPC((PAPCFUNC)RemoteCallbackStub, hThread, (ULONG_PTR)RemoteMainData)) {
								queued++;
							}

						}
						CloseHandle(hThread);
					}
				}
			} while (Thread32Next(hThreadSnap, &te32));
		}

		CloseHandle(hThreadSnap);

		HINSTANCE loadedModule = nullptr;
		auto startTime = std::chrono::steady_clock::now();
		constexpr auto timeoutDuration = std::chrono::seconds(10);
		while (!loadedModule) {
			DWORD exitCode;
			if (GetExitCodeProcess(hProcess, &exitCode) && exitCode != STILL_ACTIVE) {
				return false;
			}

		
			SIZE_T bytesRead = 0;
			APCData checkData{};
			if (!ReadProcessMemory(hProcess, RemoteMainData, &checkData, sizeof(checkData), &bytesRead) || bytesRead != sizeof(checkData)) {

			}
			else {
				loadedModule = checkData.loadedModule;
			}

			if (loadedModule == reinterpret_cast<HINSTANCE>(0x404040) || loadedModule == reinterpret_cast<HINSTANCE>(0x505050)) {

				return false;
			}

			if (std::chrono::steady_clock::now() - startTime > timeoutDuration) {

				break;
			}
			Sleep(10);
		}

		// Set proper protection for each section
		SectionHeader = IMAGE_FIRST_SECTION(NtHeader);
		for (WORD SectionCount = 0; SectionCount < NtHeader->FileHeader.NumberOfSections; SectionCount++, SectionHeader++) {
			if (SectionHeader->Misc.VirtualSize) {
				PVOID sectionAddr = (PVOID)((ULONGLONG)ImageBase + SectionHeader->VirtualAddress);
				DWORD newProt = GetSectionProtection(SectionHeader->Characteristics);
				_pCtx.Prot(sectionAddr, SectionHeader->Misc.VirtualSize, newProt, &oldProt);
			}
		}

		// (Risk Crash) After Call Entry Point Change Protection No Access
		//_pCtx.Prot(PageAddressPageOfEntryPoint, PageSizePageOfEntryPoint, PAGE_NOACCESS, &OriginalEntryPointProt);

		/* ---------------------------- STABILITY / CLEANUP FEATURES ---------------------------------*/

		std::vector<BYTE> ZeroBuffer(HeadersSize + AllocateStubSize + AllocateDataSize, 0);

		// Wipe PE headers
		_pCtx.Prot(ImageBase, HeadersSize, PAGE_READWRITE, &oldProt);
		_pCtx.Write(ImageBase, ZeroBuffer.data(), HeadersSize);
		_pCtx.Prot(ImageBase, HeadersSize, PAGE_NOACCESS, &oldProt);

		// Wipe Callback Stub
		_pCtx.Prot(RemoteCallbackStub, AllocateStubSize, PAGE_READWRITE, &oldProt);
		_pCtx.Write(RemoteCallbackStub, ZeroBuffer.data(), AllocateStubSize);
		_pCtx.Prot(RemoteCallbackStub, AllocateStubSize, PAGE_NOACCESS, &oldProt);

		// Wipe Callback Data
		_pCtx.Prot(RemoteMainData, AllocateDataSize, PAGE_READWRITE, &oldProt);
		_pCtx.Write(RemoteMainData, ZeroBuffer.data(), AllocateDataSize);
		_pCtx.Prot(RemoteMainData, AllocateDataSize, PAGE_NOACCESS, &oldProt);
		return TRUE;
		
	}

	void QniqueMapper::Close() noexcept {
		
	}
}
