#include <cstdio>
#include <cstdint>
#include <set>
#include <map>

#include <windows.h>

#include "ia32/asm.h"
#include "lib/mp.h"
#include "detours/detours.h"
#include "udis86/udis86.h"

#include "../hvpp/hvpp/lib/ioctl.h"

#define PAGE_SIZE       4096
#define PAGE_ALIGN(Va)  ((PVOID)((ULONG_PTR)(Va) & ~(PAGE_SIZE - 1)))

std::map<PVOID, std::set<PVOID>> to_unlock_pages;

auto Hook = [](void** OriginalFunction, void* HookedFunction) {
	DetourTransactionBegin();
	DetourUpdateThread(GetCurrentThread());
	DetourAttach(OriginalFunction, HookedFunction);
	DetourTransactionCommit();
};

auto Unhook = [](void** OriginalFunction, void* HookedFunction) {
	DetourTransactionBegin();
	DetourUpdateThread(GetCurrentThread());
	DetourDetach(OriginalFunction, HookedFunction);
	DetourTransactionCommit();
};

auto Disassemble = [](void* Address) {
	ud_t u;
	ud_init(&u);

	ud_set_input_buffer(&u, (uint8_t*)Address, 32);
	ud_set_mode(&u, 64);
	ud_set_syntax(&u, UD_SYN_INTEL);

	while (ud_disassemble(&u))
	{
		printf("\t%s\n", ud_insn_asm(&u));
	}
};

typedef struct ept_hook_info {
	void* original_page;
	void* read_write_page;
	void* execute_page;
} hook_info, *phook_info;

auto Hide = [](phook_info EPTinfo) {
	struct CONTEXT { phook_info EPTinfo; } Context{ EPTinfo };
	ForEachLogicalCore([](void* ContextPtr) {
			CONTEXT* Context = (CONTEXT*)ContextPtr;
			ia32_asm_vmx_vmcall('hook', (uint64_t)Context->EPTinfo, 0, 0);
		}, &Context
	);
};

auto Unhide = [](void* OriginalPage) {
	struct CONTEXT { void* OriginalPage; } Context{ OriginalPage };
	ForEachLogicalCore([](void* ContextPtr) {
			CONTEXT* Context = (CONTEXT*)ContextPtr;
			ia32_asm_vmx_vmcall('unhk', (uint64_t)Context->OriginalPage, 0, 0);
		}, &Context
	);
};

auto Detect = [](void* HyperV_Trap) {
	struct CONTEXT { void* HyperV_Trap; } Context{ HyperV_Trap };
	ForEachLogicalCore([](void* ContextPtr) {
		CONTEXT* Context = (CONTEXT*)ContextPtr;
		ia32_asm_vmx_vmcall('detc', (uint64_t)Context->HyperV_Trap, 0, 0);
		}, &Context
	);
};

phook_info InstallEptHook(PVOID original_page, PVOID read_write_page, PVOID excute_page) {

	phook_info epthook = (phook_info)malloc(sizeof(hook_info));
	epthook->original_page	= original_page;
	epthook->read_write_page= read_write_page;
	epthook->execute_page	= excute_page;
	Hide(epthook);
	printf(
		"[+] Hooked page: %#p with:\n\tRead_Write:\t %#p\n\tExec:\t %#p\n\n",
		original_page,
		read_write_page,
		excute_page
	);

	return epthook;
}

void UninstallEptHook(phook_info epthook) {

	Unhide(epthook->original_page);
	printf("[+] Unhooked page: %#p\n\n", epthook->original_page);
	free(epthook);
}

int main() {

	//PVOID KUserSharedData = (PVOID)0x7FFE0000,
	//fake_page = malloc(PAGE_SIZE * 2), fake_page_align = PAGE_ALIGN((ULONG_PTR)fake_page + PAGE_SIZE);
	//memcpy(fake_page_align, KUserSharedData, PAGE_SIZE);
	//((volatile PBYTE)fake_page_align)[0x2d4] = 0;
	//phook_info epthook = InstallEptHook(KUserSharedData, fake_page_align, fake_page_align);
	//printf("After  hook: KD_DEBUGGER_ENABLED = %u\n", ((volatile PBYTE)KUserSharedData)[0x2d4]);
	//system("pause");
	//UninstallEptHook(epthook);
	//printf("Unhook     : KD_DEBUGGER_ENABLED = %u\n", ((volatile PBYTE)KUserSharedData)[0x2d4]);
	//free(fake_page);
	//system("pause");

	unsigned char trap_status[32];
	Detect(trap_status);
	printf("Initial HyperV trap status:\n");
	Disassemble(trap_status);

	while (true) {
		printf("\n[1]\tDetect HyperV trap\n[2]\tExit\nChoose: ");
		int choice;
		scanf("%d", &choice);
		switch (choice) {
			case 1:
			{
				Detect(trap_status);
				printf("\nHyperV trap status:\n");
				Disassemble(trap_status);
				break;
			}
			case 2:
			{
				return 0;
			}
		}
	}

	return 0;

}

