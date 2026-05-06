#include "../sdk/xor.h"
#include "spoofer.h"
#include "Driverinit.h"
#include <cstdint>
uintptr_t lexemvevirtualaddy;
HWND LAHND = NULL;

#pragma once

/* ############### */
/* IOCTL FUNCTIONS */
/* ############### */

// Define IOCTL Macro/Shortcut
#define BASE_IOCTL_CODE(code) CTL_CODE(FILE_DEVICE_UNKNOWN, (code), METHOD_BUFFERED, FILE_SPECIAL_ACCESS)

// Define IOCTL commands
#define IOCTL_READ_MEMORY BASE_IOCTL_CODE(0xA1B2C3D4)
#define IOCTL_READ_MEMORY2 BASE_IOCTL_CODE(0xE5F6A7B8)
#define IOCTL_WRITE_MEMORY BASE_IOCTL_CODE(0x9C8B7A6D)
#define IOCTL_WRITE_MEMORY2 BASE_IOCTL_CODE(0x5E4F3D2C)
#define IOCTL_FIND_GUARDED_REGION BASE_IOCTL_CODE(0x1A2B3C4D)
#define IOCTL_ALLOCMEMORY BASE_IOCTL_CODE(0x7F8E9D6B)
#define IOCTL_ALLOCMEMORY2 BASE_IOCTL_CODE(0x3D4E5F6A)
#define IOCTL_FREEVIRTUALMEMORY BASE_IOCTL_CODE(0x2C3B4A5D)
#define IOCTL_PROTECTVIRTUALMEMORY BASE_IOCTL_CODE(0x6D7E8F9A)
#define IOCTL_GET_PROCESS_BASE_ADD BASE_IOCTL_CODE(0x1B2A3C4D)
#define IOCTL_GET_MODULE_BASE BASE_IOCTL_CODE(0x4F5E6D7A)
#define IOCTL_GET_PEB BASE_IOCTL_CODE(0x8A9B7E6D)
#define IOCTL_GET_DIRBASE BASE_IOCTL_CODE(0x3C4D5E6F)
#define IOCTL_GET_DIRBASENEW BASE_IOCTL_CODE(0x7F8E9A1B)
#define IOCTL_MOVE_MOUSE BASE_IOCTL_CODE(0x7A8B9C1D)
#define IOCTL_DISPLAY_AFFINITY BASE_IOCTL_CODE(0x6C7D8A5B)
#define IOCTL_IS_VALID_POINTER BASE_IOCTL_CODE(0x2E3F4A1B)
#define IOCTL_CHANGE_PID BASE_IOCTL_CODE(0xC3D4E5F6)
#define IOCTL_SPOOF BASE_IOCTL_CODE(0x5F6A7B8C)

namespace driver {
	HANDLE driverHandler = nullptr;
	uint32_t _processid = 0;

	namespace structs
	{
		/* ############ */
		/* FIND GUARDED */
		/* ############ */

		typedef struct _GET_GUARDED_REGION {
			uintptr_t       allocation;
		} GET_GUARDED_REGION, * PGUARDED_REGION;

		/* ################# */
		/* MEMORY OPERATIONS */
		/* ################# */

		typedef struct _MEMORY_OPERATION_DATA {
			uint32_t        src_pid;
			uint64_t        src_addr;
			uint64_t        dst_addr;
			size_t          size;
			PVOID           dirbase;

			uint32_t        protect;
			PVOID           allocate_base;
			uint64_t        processPEB;
		} MEMORY_OPERATION_DATA, * PMEMORY_OPERATION_DATA;

		/* ###################### */
		/* GET KERNEL MODULE BASE */
		/* ###################### */

		typedef struct _GET_KERNEL_MODULE_BASE {
			const char* moduleName;
			PVOID           moduleBase;
		} GET_KERNEL_MODULE_BASE, * PGET_KERNEL_MODULE_BASE;

		/* ########### */
		/* GET DIRBASE */
		/* ########### */

		typedef struct _GET_DIRBASE {
			uint32_t        src_pid;
			uint64_t        dirbase;
		} GET_DIRBASE, * PGET_DIRBASE;

		/* ########## */
		/* CHANGE PID */
		/* ########## */

		typedef struct _CHANGE_PID {
			uint32_t        src_pid;
			uint64_t        value;
		} CHANGE_PID, * PCHANGE_PID;

		/* ############ */
		/* BASE ADDRESS */
		/* ############ */

		typedef struct _GET_PROCESS_BASE_ADDRESS_DATA {
			uint32_t        src_pid;
			DWORD64         baseAddress;
		} GET_PROCESS_BASE_ADDRESS_DATA, * PGET_PROCESS_BASE_ADDRESS_DATA;

		/* ########## */
		/* MOUSE MOVE */
		/* ########## */

		typedef struct _MOUSE_MOVE_DATA {
			LONG            x;
			LONG            y;
			USHORT          button_flags;
		} MOUSE_MOVE_DATA, * PMOUSE_MOVE_DATA;

		/* ################ */
		/* DISPLAY AFFINITY */
		/* ################ */

		typedef struct _STREAMMODE {
			uint32_t        WindowHandle;
			uint64_t        Value;
		} STREAMMODE, * PSTREAMODE;

		/* ################ */
		/* IS VALID POINTER */
		/* ################ */

		typedef struct _ISVALIDPOINTER {
			PVOID           Address;
			BOOLEAN         Response;
		} ISVALIDPOINTER, * PISVALIDPOINTER;
	}

	bool lexemvefind_driver() {
		SPOOF_FUNC;
		const int maxRetries = 3;
		const char* errorMessage = "An error has occurred - Startup #01";
		bool success = false;
		int retryDelay = 1000; // Initial delay in milliseconds (1 second)

		for (int retry = 0; retry < maxRetries; ++retry) {
			if (!driver_init()) {
				std::cerr << "driver_init failed. Retrying in " << retryDelay << " ms..." << std::endl;
				std::this_thread::sleep_for(std::chrono::milliseconds(retryDelay));
				retryDelay *= 2; // Exponential backoff
				continue;
			}

			driverHandler = CreateFileA(
				"\\\\.\\usbhcx",
				GENERIC_READ | GENERIC_WRITE,
				0,
				nullptr,
				OPEN_EXISTING,
				FILE_ATTRIBUTE_NORMAL,
				nullptr
			);

			if (!driverHandler || (driverHandler == INVALID_HANDLE_VALUE)) {
				// std::cerr << "CreateFileA failed with error: " << GetLastError() << ". Retrying in " << retryDelay << " ms..." << std::endl;
				std::this_thread::sleep_for(std::chrono::milliseconds(retryDelay));
				retryDelay *= 2; // Exponential backoff
				continue;
			}

			success = true;
			break;
		}

		return success;
	}

	INT32 lexemvefind_process(LPCTSTR process_name) {
		PROCESSENTRY32 pt;
		HANDLE hsnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
		pt.dwSize = sizeof(PROCESSENTRY32);
		if (Process32First(hsnap, &pt)) {
			do {
				if (!lstrcmpi(pt.szExeFile, process_name)) {
					CloseHandle(hsnap);
					_processid = pt.th32ProcessID;
					return pt.th32ProcessID;
				}
			} while (Process32Next(hsnap, &pt));
		}
		CloseHandle(hsnap);
		return _processid;
	}

	uintptr_t lexemvefind_image() {
		structs::GET_PROCESS_BASE_ADDRESS_DATA requestData = { _processid };

		DeviceIoControl(
			driverHandler,                  // Device handle//wheere is original source without his modification u want see the driver side?ah yeah 
			IOCTL_GET_PROCESS_BASE_ADD,     // Control code
			&requestData,                   // Input buffer
			sizeof(requestData),            // Input buffer size
			&requestData,                   // Output buffer (reuse input buffer for output)
			sizeof(requestData),            // Output buffer size
			nullptr,                        // Bytes returned
			nullptr                         // Overlapped structure (not using overlapped I/O in this example)
		);

		return requestData.baseAddress;
	}

	auto StreamMode(uint32_t WindowHandle, uint32_t value)
	{
		structs::STREAMMODE screendata = { WindowHandle, value };

		DeviceIoControl(
			driverHandler,                  // Device handle
			IOCTL_DISPLAY_AFFINITY,         // Control code
			&screendata,                    // Input buffer
			sizeof(screendata),             // Input buffer size
			&screendata,                    // Output buffer (reuse input buffer for output)
			sizeof(screendata),             // Output buffer size
			nullptr,                        // Bytes returned
			nullptr                         // Overlapped structure (not using overlapped I/O in this 
		);
	}

	PVOID get_module_base(const char* moduleName) {
		structs::GET_KERNEL_MODULE_BASE requestData = { moduleName };

		DeviceIoControl(
			driverHandler,           // Device handle//wheere is original source without his modification u want see the driver side?ah yeah 
			IOCTL_GET_MODULE_BASE,			// Control code
			&requestData,                   // Input buffer
			sizeof(requestData),            // Input buffer size
			&requestData,                   // Output buffer (reuse input buffer for output)
			sizeof(requestData),            // Output buffer size
			nullptr,                        // Bytes returned
			nullptr                         // Overlapped structure (not using overlapped I/O in this example)
		);

		return requestData.moduleBase;
	}

	auto readvm(uint32_t src_pid, uint64_t src_addr, uint64_t dst_addr, size_t size) -> ULONG
	{
		if (src_pid == 0 || src_addr == 0) return 0;

		structs::MEMORY_OPERATION_DATA requestData = { src_pid, src_addr, dst_addr, size, 0 };

		return DeviceIoControl(
			driverHandler,                  // Device handle
			IOCTL_READ_MEMORY,              // Control code
			&requestData,                   // Input buffer
			sizeof(requestData),            // Input buffer size
			&requestData,                   // Output buffer (reuse input buffer for output)
			sizeof(requestData),            // Output buffer size
			nullptr,                        // Bytes returned
			nullptr                         // Overlapped structure (not using overlapped I/O in this example)
		);
	}

	auto writevm(uint32_t src_pid, uint64_t src_addr, uint64_t dst_addr, size_t size) -> void
	{
		if (src_pid == 0 || src_addr == 0) return;

		structs::MEMORY_OPERATION_DATA requestData = { src_pid, src_addr, dst_addr, size, 0 };

		DeviceIoControl(
			driverHandler,                  // Device handle
			IOCTL_WRITE_MEMORY,             // Control code
			&requestData,                   // Input buffer
			sizeof(requestData),            // Input buffer size
			&requestData,                   // Output buffer (reuse input buffer for output)
			sizeof(requestData),            // Output buffer size
			nullptr,                        // Bytes returned
			nullptr                         // Overlapped structure (not using overlapped I/O in this example)
		);
	}

	auto move_mouse(LONG x, LONG y, USHORT button_flags) -> void
	{
		structs::MOUSE_MOVE_DATA mouseData = { x, y, button_flags };

		DeviceIoControl(
			driverHandler,           // Device handle
			IOCTL_MOVE_MOUSE,               // Control code
			&mouseData,                     // Input buffer
			sizeof(mouseData),              // Input buffer size
			&mouseData,                     // Output buffer (reuse input buffer for output)
			sizeof(mouseData),              // Output buffer size
			nullptr,                        // Bytes returned
			nullptr                         // Overlapped structure (not using overlapped I/O in this example)
		);
	}

	template <typename T>
	T read(uintptr_t src, size_t size = sizeof(T)) {
		SPOOF_FUNC;

		T buffer;
		auto status = readvm(_processid, src, (uintptr_t)&buffer, size);

		return buffer;
	}


	template <typename T>
	void write(uint64_t src, T data, size_t size = sizeof(T))
	{
		SPOOF_FUNC;
		writevm(_processid, src, (uint64_t)&data, size);
	}
}
