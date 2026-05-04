#include "kstructs.h"
#include "vmexit_custom.h"

#include <hvpp/lib/cr3_guard.h>
#include <hvpp/lib/mp.h>
#include <hvpp/lib/mm.h>
#include <hvpp/lib/log.h>

#define PAGE_OFFSET(Va) ((uintptr_t)(Va) & (PAGE_SIZE - 1))

#define MAX_USER_VA 0x00007FFFFFFFFFFFull
#define IS_USER_VA(Va) ((uintptr_t)(Va) <= MAX_USER_VA)

namespace
{
	constexpr int kHyperVTrapPageCount = 12;
	constexpr int kHyperVHiddenPayloadPageCount = 10;

	template <typename T = void>
	T* allocate_contiguous_pages(size_t page_count) noexcept
	{
		PHYSICAL_ADDRESS highest{};
		highest.QuadPart = ~0ull;

		return reinterpret_cast<T*>(
			MmAllocateContiguousMemory(page_count * PAGE_SIZE, highest)
		);
	}
}

u64* g_HyperV_trap = nullptr;
u64* g_HyperV_protect = nullptr;

ept_hook_info::ept_hook_info() noexcept :
	original_page(0), read_write_page(0), execute_page(0),
	kernel_read_write_va(nullptr), kernel_execute_va(nullptr),
	enabled(false), mdl_original_page(nullptr), ref_count(0) {};

inline ept_hook_info& ept_hook_info::operator=(const ept_hook_info other) noexcept {
	this->original_page			= other.original_page;
	this->read_write_page		= other.read_write_page;
	this->execute_page			= other.execute_page;
	this->kernel_read_write_va	= other.kernel_read_write_va;
	this->kernel_execute_va		= other.kernel_execute_va;
	this->mdl_original_page		= other.mdl_original_page;
	this->enabled				= other.enabled;
	this->ref_count             = other.ref_count;
	return *this;
};

inline_hook_info::inline_hook_info() noexcept :
	target_function_page(nullptr),
	target_function_offset(0),
	hook_function_address(0),
	exec_page(nullptr),
	trampoline(nullptr),
	reserved_bytes(0),
	enabled(false) {};

inline_hook_info::inline_hook_info(u8* target_function, u8 reserved_bytes) noexcept :
	target_function_page(target_function),
	target_function_offset(0),
	hook_function_address(0),
	exec_page(nullptr),
	trampoline(nullptr),
	reserved_bytes(reserved_bytes),
	enabled(false) {};

inline void inline_hook_info::install_hook() noexcept {
	hvpp_assert(target_function_page != nullptr && trampoline != nullptr && reserved_bytes > 0);
	if (enabled)
		return;
	u8 inline_header[12] = {
		0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,	// mov rax, hook_function_address
		0xFF, 0xE0													// jmp rax
	};
	*(u64*)(inline_header + 2) = hook_function_address;
	memcpy((void*)((u64)exec_page + target_function_offset), inline_header, 12);
	u8 trampo_instruction[14] = {
		0xFF, 0x25, 0x00, 0x00, 0x00, 0x00,							// jmp qword ptr [rip + 0]
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00				// target address (8 bytes)
	};
	*(u64*)(trampo_instruction + 6) = (u64)target_function_page + target_function_offset + reserved_bytes;
	memcpy((void*)((u64)trampoline + reserved_bytes), trampo_instruction, 14);

	enabled = true;
};

inline void inline_hook_info::remove_hook() noexcept {
	hvpp_assert(target_function_page != nullptr && trampoline != nullptr && reserved_bytes > 0);
	if (!enabled)
		return;

	u8 inline_header[12] = {
		0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,	// mov rax, hook_function_address
		0xFF, 0xE0													// jmp rax
	};

	*(u64*)(inline_header + 2) = (u64)trampoline;
	memcpy((void*)((u64)exec_page + target_function_offset), inline_header, 12);

	enabled = false;
}

inline u64 calculate_checksum(u64* data) {
	u64 checksum = 0;
	checksum = data[0] * data[1];
	checksum += data[2] * data[3];
	return checksum;
}

auto vmexit_custom_handler::setup(vcpu_t& vp) noexcept -> error_code_t
{
	base_type::setup(vp);

	//
	// Set per-VCPU data and mirror current physical memory in EPT.
	//
	auto data = new per_vcpu_data{};
	data->ept.map_identity();
	vp.user_data(data);

	//
	// Enable EPT.
	//
	vp.ept(data->ept);
	vp.ept_enable();

#if 1
	// Enable exitting on 0x64 I/O port (keyboard).

	auto procbased_ctls = vp.processor_based_controls();
	procbased_ctls.use_io_bitmaps = true;
	vp.processor_based_controls(procbased_ctls);

	vmx::io_bitmap_t io_bitmap{};
	bitmap<>(io_bitmap.a).set(0x64);

	vp.io_bitmap(io_bitmap);
#else
	//
	// Turn on VM-exit on everything we support.
	//

	auto procbased_ctls = vp.processor_based_controls();

	//
	// Since VMWare handles rdtsc(p) instructions by its own
	// magical way, we'll disable our own handling.  Setting
	// this in VMWare makes the guest OS completely bananas.
	//
	// procbased_ctls.rdtsc_exiting = true;

	//
	// Use either "use_io_bitmaps" or "unconditional_io_exiting",
	// try to avoid using both of them.
	//

  // #define USE_IO_BITMAPS
  // #define DISABLE_GP_EXITING

#ifdef USE_IO_BITMAPS
	procbased_ctls.use_io_bitmaps = true;
#else
	procbased_ctls.unconditional_io_exiting = true;
#endif
	//procbased_ctls.mov_dr_exiting = true;
	procbased_ctls.cr3_load_exiting = true;
	procbased_ctls.cr3_store_exiting = true;
	procbased_ctls.invlpg_exiting = true;
	vp.processor_based_controls(procbased_ctls);

	auto procbased_ctls2 = vp.processor_based_controls2();
	procbased_ctls2.descriptor_table_exiting = true;
	vp.processor_based_controls2(procbased_ctls2);

	vmx::msr_bitmap_t msr_bitmap{};
	memset(msr_bitmap.data, 0xff, sizeof(msr_bitmap));
	vp.msr_bitmap(msr_bitmap);

#ifdef USE_IO_BITMAPS
	vmx::io_bitmap_t io_bitmap{};
	memset(io_bitmap.data, 0xff, sizeof(io_bitmap));

	//
	// Disable VMWare backdoor.
	//
	bitmap<>(io_bitmap.a).clear(0x5658);
	bitmap<>(io_bitmap.a).clear(0x5659);

	vp.io_bitmap(io_bitmap);
#endif

#ifdef DISABLE_GP_EXITING
	//
	// Catch all exceptions except #GP.
	//
	vmx::exception_bitmap_t exception_bitmap{ ~0ul };
	exception_bitmap.general_protection = false;
	vp.exception_bitmap(exception_bitmap);
#else
	//
	// Catch all exceptions.
	//
	vp.exception_bitmap(vmx::exception_bitmap_t{ ~0ul });
#endif

	//
	// VM-execution control fields include guest/host masks
	// and read shadows for the CR0 and CR4 registers.
	// These fields control executions of instructions that
	// access those registers (including CLTS, LMSW, MOV CR,
	// and SMSW).
	// They are 64 bits on processors that support Intel 64
	// architecture and 32 bits on processors that do not.
	//
	// In general, bits set to 1 in a guest/host mask correspond
	// to bits "owned" by the host:
	//   - Guest attempts to set them (using CLTS, LMSW, or
	//     MOV to CR) to values differing from the corresponding
	//     bits in the corresponding read shadow cause VM exits.
	//   - Guest reads (using MOV from CR or SMSW) return values
	//     for these bits from the corresponding read shadow.
	//
	// Bits cleared to 0 correspond to bits "owned" by the
	// guest; guest attempts to modify them succeed and guest
	// reads return values for these bits from the control
	// register itself.
	// (ref: Vol3C[24.6.6(Guest/Host Masks and Read Shadows for CR0 and CR4)])
	//
	// TL;DR:
	//   When bit in guest/host mask is set, write to the control
	//   register causes VM-exit.  Mov FROM CR0 and CR4 returns
	//   values in the shadow register values.
	//
	// Note that SHADOW register value and REAL register value may
	// differ.  The guest will behave according to the REAL control
	// register value.  Only read from that register will return the
	// fake (aka "shadow") value.
	//

	vp.cr0_guest_host_mask(cr0_t{ ~0ull });
	vp.cr4_guest_host_mask(cr4_t{ ~0ull });
#endif

	return {};
}

void vmexit_custom_handler::teardown(vcpu_t& vp) noexcept
{
	auto& data = user_data(vp);
	delete& data;

	vp.user_data(nullptr);
}

void vmexit_custom_handler::handle_execute_cpuid(vcpu_t& vp) noexcept
{
	if (vp.context().eax == 'ppvh') {
		//
		// "hello from hvpp\0"
		//
		vp.context().rax = 'lleh';
		vp.context().rbx = 'rf o';
		vp.context().rcx = 'h mo';
		vp.context().rdx = 'ppv';
	}
	else if (vp.context().rax == 0x40000000) {
		//
		// fake Microsoft Hypervisor CPUID leaf, "Microsoft Hv\0"
		//
		vp.context().eax = 0;
		vp.context().ebx = 'rciM';
		vp.context().ecx = 'foso';
		vp.context().edx = 'vH t';
	}
	else if (vp.context().rax == 0xDEADBEEF && vp.context().rcx == 0x114514) {

		auto& data = user_data(vp);

		vp.context().rax = 
			calculate_checksum(&g_HyperV_trap[156]) == data.HyperV_checksum ? 
			0 : 0x1919810;
	}
	else {
		base_type::handle_execute_cpuid(vp);
	}
}

void vmexit_custom_handler::handle_execute_vmcall(vcpu_t& vp) noexcept
{
	auto& data = user_data(vp);
	cr3_guard _{ vp.guest_cr3() };

	auto do_inline_hook = [&](void* target_func, void* hook_func, void* trampoline, u8 reserved_bytes) {
			auto target_func_page		= PAGE_ALIGN(target_func);
			auto target_func_offset		= PAGE_OFFSET(target_func);
			auto pa_target_func_page	= pa_t::from_va(target_func_page);
			auto& inline_hook_entry		= data.inline_hooks[(u64)target_func];
			auto& ept_hook_entry		= data.ept_hooks[pa_target_func_page.value()];

			if (inline_hook_entry.enabled) return;

			inline_hook_entry.target_function_page		= target_func_page;
			inline_hook_entry.target_function_offset	= target_func_offset;
			inline_hook_entry.hook_function_address		= (u64)hook_func;
			inline_hook_entry.trampoline				= trampoline;
			inline_hook_entry.reserved_bytes			= reserved_bytes;

			vp.guest_read_memory((u64)target_func_page + target_func_offset, inline_hook_entry.trampoline, inline_hook_entry.reserved_bytes);

			if (!ept_hook_entry.enabled) {
				// The first API hook on this page, set up EPT hook for the page.
				void* k_exec = mm::system_allocator()->allocate_aligned(PAGE_SIZE, PAGE_SIZE);
				vp.guest_read_memory(target_func_page, k_exec, PAGE_SIZE);
				ept_hook_entry.original_page		= pa_target_func_page;
				ept_hook_entry.read_write_page		= pa_target_func_page;
				ept_hook_entry.execute_page			= pa_t::from_va(k_exec);
				ept_hook_entry.kernel_read_write_va = target_func_page;
				ept_hook_entry.kernel_execute_va	= k_exec;
				ept_hook_entry.enabled				= true;

				auto aligned_2mb = pa_target_func_page.value() & ept_pd_t::mask;
				vp.ept().split_2mb_to_4kb(aligned_2mb, aligned_2mb);
				auto pte = vp.ept().map_4kb(pa_target_func_page, pa_target_func_page, epte_t::access_type::read_write);
				if (pte) pte->memory_type = static_cast<u64>(ia32::memory_type::write_back);

				vmx::invept_single_context(vp.ept().ept_pointer());
			}

			ept_hook_entry.ref_count++;
			inline_hook_entry.exec_page = (u8*)ept_hook_entry.kernel_execute_va;
			inline_hook_entry.install_hook();

			hvpp_trace("Inline hook deployed for API: 0x%p", target_func);
		};

	auto undo_inline_hook = [&](void* target_func) {
		auto target_func_page = PAGE_ALIGN(target_func);
		auto pa_target_func_page = pa_t::from_va(target_func_page);
		auto& inline_hook_entry = data.inline_hooks[(u64)target_func];

		if (!inline_hook_entry.enabled) return;

		// Note: We no longer destroy the EPT refcount or inline context here!
		// We simply write the Trampoline jump sequence to "bypass" the proxy.
		inline_hook_entry.remove_hook();

		hvpp_trace("Inline hook DISABLED for API: 0x%p", target_func);
	};

	switch (vp.context().rcx)
	{
		case 'hook':
			// Perform EPT hook
			// guest rdx: pointer to ept_hook_args struct in guest memory
			// ept_hook_args:
			//  - original_page: the original page to hook
			//  - read_write_page: the page to use when read/write access is attempted
			//  - execute_page: the page to use when execute access is attempted (can be the same as read_write_page if execute-only page is not needed)
		{
			auto p_hook_info = vp.context().rdx_as_pointer;
			ept_hook_info::ept_hook_args hook_info{};
			vp.guest_read_memory(p_hook_info, &hook_info, sizeof(ept_hook_info::ept_hook_args));
			auto original_page = pa_t::from_va(hook_info.original_page);
			auto& entry = data.ept_hooks[original_page.value()];

			if (IS_USER_VA(hook_info.original_page)) {
				PMDL mdl = IoAllocateMdl(hook_info.original_page, PAGE_SIZE, FALSE, FALSE, nullptr);

				__try {
					MmProbeAndLockPages(mdl, UserMode, IoReadAccess);
					entry.mdl_original_page = mdl;
				}
				__except (EXCEPTION_EXECUTE_HANDLER) {
					IoFreeMdl(mdl);
					hvpp_trace("vmcall (lock) failed to lock page: 0x%p", hook_info.original_page);
					break;
				}

				hvpp_trace("vmcall (lock) locked page: 0x%p", hook_info.original_page);
			}

			void* k_read_write	= mm::system_allocator()->allocate_aligned(PAGE_SIZE, PAGE_SIZE);
			void* k_exec		= hook_info.execute_page == hook_info.read_write_page
								? k_read_write : mm::system_allocator()->allocate_aligned(PAGE_SIZE, PAGE_SIZE);

			if (!k_read_write || !k_exec) {
				hvpp_trace("vmcall (EPT hook) failed to allocate kernel backing pages");
				mm::system_allocator()->free(k_read_write);
				if (k_exec && k_exec != k_read_write) mm::system_allocator()->free(k_exec);
				break;
			}

			vp.guest_read_memory(hook_info.read_write_page, k_read_write, PAGE_SIZE);
			if (k_exec != k_read_write) vp.guest_read_memory(hook_info.execute_page, k_exec, PAGE_SIZE);

			pa_t read_write_page_pa = pa_t::from_va(k_read_write);
			pa_t exec_page_pa		= pa_t::from_va(k_exec);

			entry.original_page			= original_page;
			entry.read_write_page		= read_write_page_pa;
			entry.execute_page			= exec_page_pa;
			entry.kernel_read_write_va	= k_read_write;
			entry.kernel_execute_va		= k_exec;
			entry.enabled				= true;

			auto aligned_2mb = original_page.value() & ept_pd_t::mask;
			vp.ept().split_2mb_to_4kb(aligned_2mb, aligned_2mb);
			auto pte = vp.ept().map_4kb(original_page, read_write_page_pa, epte_t::access_type::read_write);
			if (pte) pte->memory_type = static_cast<u64>(ia32::memory_type::write_back);

			vmx::invept_single_context(vp.ept().ept_pointer());
			hvpp_trace("vmcall (EPT hook) original page: 0x%p", hook_info.original_page);
			break;
		}

		case 'unhk':
			// Undo EPT hook by merging 4kb page back to 2mb, and unmapping the kernel pages.
			// guest rdx: pointer to the original page of the EPT hook to remove
		{
			auto original_page	= pa_t::from_va(vp.context().rdx_as_pointer);
			auto& entry			= data.ept_hooks[original_page.value()];

			MmUnlockPages(entry.mdl_original_page);
			IoFreeMdl(entry.mdl_original_page);
			hvpp_trace("vmcall (unlock) unlocked page for EPT hook at: 0x%p", original_page);

			mm::system_allocator()->free(entry.kernel_read_write_va);
			if(entry.kernel_execute_va != entry.kernel_read_write_va)
				mm::system_allocator()->free(entry.kernel_execute_va);

			vp.ept().join_4kb_to_2mb(entry.original_page & ept_pd_t::mask, entry.original_page & ept_pd_t::mask);
			data.ept_hooks.erase(original_page.value());
			vmx::invept_single_context(vp.ept().ept_pointer());

			hvpp_trace("vmcall (EPT unhook)");
			break;
		}

		case 'ilhk':
			// Do inline hook by writing jump to the hook function on the execute page, and remap the target page to the execute page.
			// guest rdx: pointer to inline_hook_info struct in guest memory
			// inline_hook_info:
			//  - target_function_page: the address of the target function to hook
			//	- hook_function_address: the address of the hook function
			//  - trampoline: the address of the trampoline to execute original instructions and jump back to the target function
			//  - reserved_bytes: the number of bytes reserved for the hook
		{
			//hvpp_assert(0);
			auto p_inline_hook_info = vp.context().rdx_as_pointer;
			inline_hook_info::inline_hook_args hook_info{};
			vp.guest_read_memory(p_inline_hook_info, &hook_info, sizeof(inline_hook_info::inline_hook_args));

			do_inline_hook(hook_info.target_function, hook_info.hook_function, hook_info.trampoline, hook_info.reserved_bytes);
			break;
		}

		case 'rmhk':
			// Remove inline hook
			// guest rdx: pointer to target function of the inline hook in guest memory
		{
			auto target_func = vp.context().rdx_as_pointer;

			undo_inline_hook(target_func);
			break;
		}

		case 'detc':
		{
			auto trap_status = vp.context().rdx_as_pointer;

			if (data.HyperV_checksum) {
				u64 now_checksum = 0;
				now_checksum = calculate_checksum(&g_HyperV_trap[156]);
				hvpp_assert(now_checksum == data.HyperV_checksum);
			}
			else {
				if (g_HyperV_protect == nullptr || g_HyperV_trap == nullptr) {
					g_HyperV_protect	= allocate_contiguous_pages<u64>(1);
					g_HyperV_trap		= allocate_contiguous_pages<u64>(kHyperVTrapPageCount);

					if (!g_HyperV_protect || !g_HyperV_trap) {
						if (g_HyperV_protect) {
							MmFreeContiguousMemory(g_HyperV_protect);
							g_HyperV_protect = nullptr;
						}

						if (g_HyperV_trap) {
							MmFreeContiguousMemory(g_HyperV_trap);
							g_HyperV_trap = nullptr;
						}

						hvpp_trace("Failed to allocate contiguous Hyper-V trap/protect pages");
						break;
					}

					u64 trap_bytes[2 * PAGE_SIZE / sizeof(u64)] = {
						0xFFF0002548C48B48,0x4800000FC00548FF,0x480038608348E08B,0x894800000900898D,0x8348204889481841,0x9E840F00FA,0x65E80F7501FA8348,0x20244C8B48FFFF7D,0xC0334500000089E9,0x3345D23345C93345,0xEF0F66C0EF0F66DB,0xEF0F66D2EF0F66C9,0xEF0F66E4EF0F66DB,0x33F633DB33ED33ED,0x45ED3345E43345FF,0xEF0F66FF3345F633,0xF4566FFEF0F66F6,0x66C9EF0F4566C0EF,0xEF0F4566D2EF0F45,0x4566E4EF0F4566DB,0xF6EF0F4566EDEF0F,0x8B4865FFEF0F4566,0x8B48000000402514,0x448D48000002A892,0x290F10E883482024,0x4980F475C23B4800,0x48FFFE4969E88020,0xFC231FE820244C8B,0x66666666661DEBFF,0x841F0F6666,0x6666666666660000,0x841F0F,0x428B4C2024548B48,0x1D453D83482EEB10,0x808B492474000040,0x35053B4800000480,0xCA8B4C147400401D,0xB920EAC148D08B48,0x8B49300F00000048,0x8065000001AFE9D1,0xF6080000006C250C,0x21428A2974012142,0x8B4865214288FE24,0x8B4800000040250C,0x448D48000002A889,0x290F10E883482024,0x8065F475C13B4800,0x48060000006C250C,0xF6670C183480A8B,0x840F00207A80C0EF,0x8B48257F0000008A,0x8B48B8698B48A859,0x8B4CC8798B48C071,0x8B4CF8698B4CF061,0x2042F608798B4C31,0x90818D48637401,0x2F74402042F60000,0xF078280FE070280F,0x48280F4400280F44,0xF442050280F4410,0x4060280F44305828,0x280F445068280F44,0xF7078280F446070,0xFF040290FE04029,0x290F1040290F0029,0x290F3040290F2040,0x290F5040290F4040,0x42C67040290F6040,0x280F2049280F8020,0x280F4059280F3051,0x290F6069280F5061,0x290F3041290F2041,0x290F5041290F4041,0x83502504F6656041,0xF651274010000,0xC66500008352252C,0x4D00000083502504,0x1B810488B,0x12691B00F41D233,0x8B4CA0518B480000,0x8B4CD8498B4CD041,0x290FE8598B4CE051,0x290FB041290FA041,0x290FD041290FC041,0x290FF041290FE041,0x41C7481041280F01,0x41C7480000000010,0x418B480000000018,0x8B48282444894898,0x9041C7489041,0x9841C7480000,0x4828244C8B480000,0x282444C7,0xA8B48000000D2E9,0x207A8070C18348,0xA8598B481F7F6174,0xC0718B48B8698B48,0xF0618B4CC8798B48,0x4C318B4CF8698B4C,0x74402042F608798B,0x90818D4836,0xF078280FE070280F,0x48280F4400280F44,0xF442050280F4410,0x4060280F44305828,0x280F445068280F44,0xC67078280F446070,0xF1041280F002042,0xF3051280F204928,0xF5061280F405928,0x502504F665606928,0xF65127401000083,0x6500008352252C00,0x83502504C6,0x1B810488B4D,0x2691B00F41D23300,0x4890418B48000001,0x4CD0418B4CA0518B,0x4CE0518B4CD8498B,0x7498498B48E8598B,0x132E9C3010F08,0x12AE9C2010F00,0x302444C700,0x8B4828244C894800,0x8948098B4820244C,0x5989481051894801,0x7189482869894818,0x41894C3879894830,0x51894C4849894C40,0x61894C5859894C50,0x71894C6869894C60,0x448B487879894C70,0x8D48084189482824,0x290F1040290F7041,0x290F3050290F2048,0x290F5060290F4058,0xEB2024548B486068,0x45C93345C0334546,0xEF0F66DB3345D233,0xEF0F66C9EF0F66C0,0xEF0F66DBEF0F66D2,0x33ED33EDEF0F66E4,0xE43345FF33F633DB,0x3345F63345ED3345,0x806528245C8948FF,0xEBF90000006C2524,0x4019BF3D834854,0x45EBE8AE0F057401,0x48B910428B4C,0x4820E2C148320F00,0x802349D08B4CC20B,0x8080894900000488,0x198E158B48000004,0x20EAC148C28B0040,0x1C2F741300F,0x8B48E8AE0F0A7400,0xD506E807EB20244C,0x24548B48F2EBFFFF,0x5E90000181AE830,0x2444C70D74FFFFFC,0xFECFE98000101130,0x1012302444C7FFFF,0xCCFFFFFEC2E98000,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0x6C2504F665,0x110EC81482C7504,0x10024848D480000,0x8948D85889480000,0x894CE8708948E078,0x894CF868894CF060,0x4808EB0878894C30,0xF0000010024848D,0x247C290F20247429,0x44402444290F4430,0x290F4450244C290F,0x245C290F44602454,0xF448060290F4470,0xA070290F44906829,0xD0200FB078290F44,0xC024848948,0xE8C48B4C80558D48,0x248C8B480002A974,0x48D1220F000000C0,0xF00000100248C8D,0x247C280F20247428,0x44402444280F4430,0x280F4450244C280F,0x245C280F44602454,0xF448061280F4470,0xA071280F44906928,0x4F665B079280F44,0x3274080000006C25,0x2444290FC0EF0F66,0x290F302444290F20,0x502444290F402444,0x44290F602444290F,0x290F8041290F7024,0x290FA041290F9041,0x6C2504F665B041,0x598B482275040000,0x718B48E0798B48D8,0x698B4CF0618B4CE8,0x8798B4C318B4CF8,0x6500000110C48148,0x60000006C2504F6,0xF665000000CD840F,0x74040000006C2504,0x100248C8D4848,0x798B48D8598B4800,0x618B4CE8718B48E0,0x318B4CF8698B4CF0,0xC0EF0F6608798B4C,0xE041290FD041290F,0x4801290FF041290F,0xF66500000110C481,0x74020000006C2504,0x55280FF04D280F7A,0x65280F105D280F00,0x45290F306D280F20,0x45290F0045290FF0,0x45290F2045290F10,0x4D8B48A8458B4830,0x458B4CB8558B48B0,0x558B4CC84D8B4CC0,0x45290FD85D8B4CD0,0x45290FB045290FA0,0x45280FD045290FC0,0xE045C748E0,0xE845C74800,0x84C748786D8B4800,0xF824,0xFE045280F38EB00,0xF0055280FF04D28,0xF2065280F105D28,0x48A8458B48306D28,0x4CB8558B48B04D8B,0x4CC84D8B4CC0458B,0x48D85D8B4CD0558B,0x108C48148786D8B,0x66666666CF480000,0x841F0F666666,0x6666666666000000,0x841F0F6666,0x441F0F660000,0xF8EC81485553,0x8024AC8D4800,0x4D8948A845894800,0x45894CB8558948B0,0x55894CC84D894CC0,0x45290FD85D894CD0,0x55290FF04D290FE0,0x65290F105D290F00,0xF665FC306D290F20,0x74060000006C2504,0x6C2504F6657C,0xC933C03335740200,0xC93345C03345D233,0xF66DB3345D23345,0xF66C9EF0F66C0EF,0xF66DBEF0F66D2EF,0xF665EDEF0F66E4EF,0x74040000006C2504,0x110EC81483C,0x10024848D48,0xE0788948D8588948,0xF060894CE8708948,0x4C30894CF868894C,0x33F633DB33087889,0x45ED3345E43345FF,0xC1C748FF3345F633,0xFFFCA7E90000100A,0x66666666666666FF,0x841F0F,0xF66666666666666,0x660000000000841F,0x841F0F,0xF8EC81485553,0x8024AC8D4800,0x4D8948A845894800,0x45894CB8558948B0,0x55894CC84D894CC0,0x45290FD85D894CD0,0x55290FF04D290FE0,0x65290F105D290F00,0xF665FC306D290F20,0x74060000006C2504,0x6C2504F6657C,0xC933C03335740200,0xC93345C03345D233,0xF66DB3345D23345,0xF66C9EF0F66C0EF,0xF66DBEF0F66D2EF,0xF665EDEF0F66E4EF,0x74040000006C2504,0x110EC81483C,0x10024848D48,0xE0788948D8588948,0xF060894CE8708948,0x4C30894CF868894C,0x33F633DB33087889,0x45ED3345E43345FF,0xC1C748FF3345F633,0xFFFBA7E900001001,0x66666666666666FF,0x841F0F,0xF66666666666666,0x660000000000841F,0x841F0F,0x81C4253C8365,0x253C8348650E7500,0x48027500000080C0,0xF8EC81485553CF,0x8024AC8D480000,0x8948A84589480000,0x894CB8558948B04D,0x894CC84D894CC045,0x290FD85D894CD055,0x290FF04D290FE045,0x290F105D290F0055,0xE9FC306D290F2065,0x2504F66500000087,0x657C74060000006C,0x20000006C2504F6,0xD233C933C0333574,0x3345C93345C03345,0xC0EF0F66DB3345D2,0xD2EF0F66C9EF0F66,0xE4EF0F66DBEF0F66,0x2504F665EDEF0F66,0x483C74040000006C,0x8D4800000110EC81,0x8948000001002484,0x8948E0788948D858,0x894CF060894CE870,0x78894C30894CF868,0x45FF33F633DB3308,0xF63345ED3345E433,0x41D1923D80FF3345,0xAE0F0EEB02740000,0x80858948C033E8,0x48B924EB0000,0x4820E2C148320F00,0x80958948D00B,0x4012B8158B4800,0x300F20EAC148C28B,0x250C8B4865,0xC4B98080558D4800,0x17F850F00000081,0x65FFFEA2B9E80000,0x25048B48,0x750100016270B880,0x20001627080C628,0xC1C748FFFFCDDBE8,0xFFDB4FE800000001,0x25048B4865FF,0x1627080C60000,0x41D0FC3D8000,0x80858B481574,0x20EAC148D08B4800,0xE9300F00000048B9,0x2504F665000000DC,0xCD840F060000006C,0x6C2504F665000000,0x8D48487404000000,0x8B4800000100248C,0x8B48E0798B48D859,0x8B4CF0618B4CE871,0x798B4C318B4CF869,0x41290FC0EF0F6608,0x41290FE041290FD0,0x10C4814801290FF0,0x6C2504F665000001,0x280F7A7402000000,0x280F0055280FF04D,0x280F2065280F105D,0x290FF045290F306D,0x290F1045290F0045,0x8B483045290F2045,0x8B48B04D8B48A845,0x8B4CC0458B4CB855,0x8B4CD0558B4CC84D,0x290FA045290FD85D,0x290FC045290FB045,0xC748E045280FD045,0xC74800000000E045,0x8B4800000000E845,0xF82484C748786D,0x38EB000000000000,0xF04D280FE045280F,0x105D280F0055280F,0x306D280F2065280F,0xB04D8B48A8458B48,0xC0458B4CB8558B48,0xD0558B4CC84D8B4C,0x786D8B48D85D8B4C,0x4800000108C48148,0x6C2504F665CF,0x10EC81482C750400,0x24848D48000001,0x48D8588948000001,0x4CE8708948E07889,0x4CF868894CF06089,0x8EB0878894C3089,0x10024848D48,0x7C290F202474290F,0x402444290F443024,0xF4450244C290F44,0x5C290F4460245429,0x448060290F447024,0x70290F449068290F,0x200FB078290F44A0,0xC024848948D0,0xFE9F97E8C48B4C00,0xC0248C8B48FF,0x248C8D48D1220F00,0x2474280F00000100,0xF4430247C280F20,0x4C280F4440244428,0x602454280F445024,0xF4470245C280F44,0x9069280F44806128,0x280F44A071280F44,0x6C2504F665B079,0xEF0F663274080000,0x290F202444290FC0,0x402444290F302444,0x44290F502444290F,0xF702444290F6024,0xF9041290F804129,0x65B041290FA04129,0x40000006C2504F6,0x8B48D8598B482275,0x8B4CE8718B48E079,0x8B4CF8698B4CF061,0xC4814808798B4C31,0xFFFD80E900000110,0x66666666666666FF,0x841F0F,0xF66666666666666,0x660000000000841F,0x1F0F666666666666,0x6666000000000084,0x841F0F6666666666,0x1F0F0000000000,0xF8EC81485553,0x8024AC8D4800,0x4D8948A845894800,0x45894CB8558948B0,0x55894CC84D894CC0,0x45290FD85D894CD0,0x55290FF04D290FE0,0x65290F105D290F00,0xF665FC306D290F20,0x74060000006C2504,0x6C2504F6657C,0xC933C03335740200,0xC93345C03345D233,0xF66DB3345D23345,0xF66C9EF0F66C0EF,0xF66DBEF0F66D2EF,0xF665EDEF0F66E4EF,0x74040000006C2504,0x110EC81483C,0x10024848D48,0xE0788948D8588948,0xF060894CE8708948,0x4C30894CF868894C,0x33F633DB33087889,0x45ED3345E43345FF,0xC1C748FF3345F633,0xFFF667E90000100B,0x66666666666666FF,0x841F0F,0xF66666666666666,0x660000000000841F,0x841F0F,0xF8EC81485553,0x8024AC8D4800,0x4D8948A845894800,0x45894CB8558948B0,0x55894CC84D894CC0,0x45290FD85D894CD0,0x55290FF04D290FE0,0x65290F105D290F00,
						0x4848245C8B480000,0x30C483485024748B,0xCCCCCCCCCCCCC35F,0xCCCCCCCCCCCCCCCC,0x74894808245C8948,0x5641544157551824,0xEC8348EC8B485741,0x45BFFFFF90828D60,0x4CFA8BF08B49FF33,0x86860F01F883F18B,0x25048B4865000007,0xF0458948000083A8,0x83A025048B4865,0x888B4C4845894C00,0x41B60F4100000190,0xF10FA83F8458814,0x17FA8300000BE484,0xFA8300000B6A840F,0x8300000B25840F1B,0x3C6840F3AFA,0xAF5860F47FA83,0xAD0860F49FA8300,0x8BFA810000,0x860F00000AA5840F,0x8FFA8100000ADA,0xA33860F0000,0x840F000000FEFA81,0x10AFA81000009E2,0x37E840F0000,0x840F0000010BFA81,0x174FA810000098A,0x93D840F0000,0x840F00000175FA81,0x176FA81000008F0,0x8A3840F0000,0x840F00000179FA81,0x17AFA8100000342,0x87E840F0000,0x840F000001A0FA81,0x1D9FA8100000817,0x7F9840F0000,0x860F000001FFFA81,0x21FFA8100000A4A,0x95E860F0000,0x840F00000250FA81,0x257FA8100000952,0xA26860F0000,0x860F00000259FA81,0x267FA810000093A,0xA0E860F0000,0x860F0000026FFA81,0x277FA8100000922,0x787840F0000,0x840F000002FFFA81,0x345FA810000090A,0x2A6840F0000,0x860F0000047FFA81,0x490FA81000009D2,0x28E860F0000,0x840F000004D0FA81,0xD90FA810000073E,0x6ED840F0000,0x840F00000DA0FA81,0xFA81000006BA,0x68E840F4000,0x840F40000001FA81,0x2FA8100000662,0x246840F4000,0x840F40000003FA81,0x4FA8100000628,0x5FF840F4000,0x860F4000000DFA81,0xFFA810000095A,0x216860F4000,0xEFA9BFFFFFF0828D,0x205840FFFFFFF,0xF40000021FA8100,0x2B860F000005AD84,0x23FA81000009,0x81000001E7860F40,0x85840F40000040FA,0x72FA81000005,0x810000053D840F40,0x28840F40000073FA,0x7FFA81000005,0x81000008EF860F40,0x3860F40000085FA,0x8FFA81000005,0x81000008D7860F40,0xEB860F4000009FFA,0xAFFA81000004,0x81000008BF860F40,0xD3860F400000B7FA,0xC1FA81000004,0x81000004A0840F40,0xE7840F400000C2FA,0xFFFF20828D000003,0x840FFFFFFFFDA9BF,0xFFFA81000003CA,0x146840F4000,0xFA8100000878860F,0x37B860F40000105,0x40000106FA810000,0xFA810000034F840F,0x323840F40000107,0x40000108FA810000,0xFA81000002F7840F,0x83C860F4000010F,0x40000112FA810000,0xFA8100000450860F,0x824860F40000113,0x40000115FA810000,0xFA8100000438860F,0x29B840F40000116,0x40000200FA810000,0xFA81000000C8840F,0xBC840F40001002,0x4000107FFA810000,0xFA81000007E8860F,0x25E860F40001084,0x4000108FFA810000,0xFA81000007D0860F,0x246860F4000109F,0xC0000080FA810000,0x860F000001FB840F,0x83FA81000007B2,0x19D860FC000,0x840FC0000084FA81,0x100FA8100000150,0x11A840FC000,0x840FC0000101FA81,0x102FA81000000E4,0xC6840FC000,0x7D74C0000103FA81,0x1E74C0010114FA81,0x850FC001011FFA81,0xB9D08B490000075A,0xFF792BE800080086,0x58B0000038EE9FF,0xA9FEC08300481D6C,0x13BB0A74FFFFFFFD,0x839E9000010,0xF0000011CB93844,0x114B9000000A484,0xBAFFFF476DE8C001,0x90CE8B49C0010114,0xE8C0B70F44CE8B4C,0x66D8B70FFFFF45B4,0x33F850FC085,0x458D4800000814E9,0x10001382444C7F0,0x8D4C302444894880,0x8007BB841484D,0xE801B220247C894C,0x850FC084000124BC,0xB9D68B480000032A,0xFF7893E80008007B,0x8B48000002F6E9FF,0x81E800080002B9D6,0x2E4E9FFFF78,0x482FF8C148C68B48,0x870F01F88348C0FF,0xB9D68B48FFFFFF52,0x91227E800060005,0x797E9DFB70F4100,0xF8C148C68B480000,0x1F88348C0FF482F,0x8B48FFFFFF28870F,0xFDE800060004B9D6,0xE9DFB70F41000911,0xF0458D480000076D,0x80010001382444C7,0x4D8D4C3024448948,0x4C0008000BB84148,0x15E801B220247C89,0x83850FC084000124,0xBB9D68B48000002,0xFFFF77ECE8000800,0x558D480000024FE9,0x19964E8CF8B38,0xC7F0458D48385D8B,0x4C80010001382444,0x3024448948484D8D,0x7C894C01B2C38B44,0x23C6E8CE8B492024,0x234850FC0840001,0xE8CB8BD68B480000,0x203E9FFFF77A0,0x2444C7F0458D4800,0x4489488001000138,0xB841484D8D4C3024,0x247C894C00080001,0x12388E801B220,0x1F6850FC084,0xC9E8CE8B49D68B48,0x1C4E9000358,0xA68C8E8CE8B4C,0x818B48000001B7E9,0x41CE8B4C00000190,0xF00000270B901B0,0x30D3CE81450B6,0x818B4800000197E9,0x41CE8B4C00000190,0xF1000000BB901B0,0x30D1CE81450B6,0x818B4800000177E9,0x41CE8B4C00000190,0xF1000000AB901B0,0x30CFCE81450B6,0x818B4800000157E9,0x41CE8B4C00000190,0xF10000009B901B0,0x30CDCE81450B6,0xB9384400000137E9,0x53E840F0000011C,0x3D98FB05F7480000,0x2D840F0010000000,0x1108A8D000005,0xB743BE8D68B48C0,0x1B200000106E900,0xFAE900071FD3E8,0x48FFFFFFFEB80000,0x48B48657974F03B,0xE43245000083A825,0xFCB03BE07D894C,0xEBB0A760000,0x4865000000D1E900,0x4C000083A8250C8B,0x3B841E04D8D,0x11650E8D68B00,0x48E04D8B48F0B70F,0x8898B482474C985,0x8B4830518B000001,0x1FA83FDC283E04D,0xE0C18148C4960F41,0x14EACE8000003,0x7F75F68566DEB70F,0x4000B97A75E48445,0xF0002AF19E80000,0x656875C08566D8B7,0x250C8B48,0xC4EEE800000004BA,0x480000052AE9FFFF,0x100000000000B9,0xB70F0002AEEAE800,0x48653975C08566D8,0xE800000000250C8B,0x8B4C26EBFFFFEFE4,0x7283E801B041CE,0xFC3AE801B219EB00,0x72BA10EBFFFE,0xE801B041CE8B4C40,0x66D8B70FFFFFF3EC,0x49F850F06FB83,0x8B4901B2C78B4400,0xC08400032766E8CE,0x17BB000004A3840F,0x4B1E9000010,0xFFFF2BB4E8D68B48,0x190818B48CAEB,0xB901B041CE8B4C00,0x1450B60F00090017,0x48ADEB00030B4FE8,0x8B4C00000190818B,0x90007B901B041CE,0xB32E81450B60F00,0x80B990EB0003,0xB70F0002AE32E800,0x8B488175C08566D8,0x98117E8CE8B49D6,0x8B48FFFFFF6EE900,0xCE8B4C0000019081,0x90001B901B041,0x30AF3E81450B60F,0x8B48FFFFFF4EE900,0xCE8B4C0000019081,0x90002B901B041,0x30AD3E81450B60F,0x8B48FFFFFF2EE900,0x40888B000001C881,0xCE1BA0F4800001D,0xF748FFFFFB98830F,0x6E08366C01B66DE,0x818B48FFFFFF07E9,0x1D4080F6000001C8,0x7CB91E74200000,0x7482E8D68B480008,0xC08566D8B70FFFFF,0xB6E9FFFFFEE1850F,0x11CB93844000003,0x2E0850F0000,0xFECFE900000006BB,0xFFAE8D68B48FFFF,0x48FFFFFEB5E90009,0xE800000277B9D68B,0xFFFEA3E9FFFF50F8,0x8007DB9D68B48FF,0x91E9FFFF742EE800,0x48186E3D83FFFFFE,0xFFFFFB06850F0100,0x7B9E8558D48,0x8D48000198BEE810,0x1382444C7F045,0x4C30244489488001,0x41E8458D48484D8D,0x4801B2000800A0B8,0xE8CE8B4920244489,0x850FC08400011FF4,0x7B9FFFFFE62,0x8B48FFFFFF44E910,0x29E900090FCEE8D6,0xC7F0458D48FFFFFE,0x4880010001382444,0x484D8D4C30244489,0x894C00080006B841,0x1FAEE801B220247C,0xFE1C850FC0840001,0x6B9D68B48FFFF,0xE9FFFF7385E80008,0xF0458D48FFFFFDE8,0x80010001382444C7,0x4D8D4C3024448948,0x4C00080007B84148,0x6DE801B220247C89,0xDB850FC08400011F,0x7B9D68B48FFFFFD,0xFFFF7344E8000800,0x458D48FFFFFDA7E9,0x10001382444C7F0,0x8D4C302444894880,0x80005B841484D,0xE801B220247C894C,0x850FC08400011F2C,0xB9D68B48FFFFFD9A,0xFF7303E800080005,0x8B48FFFFFD66E9FF,0x908B48000001C881,0xB84800001D38,0x8548000400000000,0x48FFFFF9C7840FD0,0x850FFFFFFFFEC6F7,0xB9D68B48FFFFF9BA,0xFF4053E80000010B,0x8D48FFFFFD26E9FF,0x1943BE8CF8B3855,0x458B442774C08400,0x2444C7F0458D4838,0x4901B28001000130,0xE82824448948CE8B,0x850FC0840002D13C,0x8BD68B48FFFFFD12,0xE1E9FFFF4F36E8CF,0x1C8818B48FFFFFC,0x9F5880F60000,0x48FFFFF94F840F02,0x1382444C7F0458D,0xFFF4828D44800100,0x4530244489480007,0xB220247C894CC933,0xC08400011E52E801,0x978DFFFFFCC0850F,0x41CE8B4CFFFFFF74,0x65A6E8CE8B4901B0,0x5EE9DFB70F41000C,0x11CB93844000001,0xFFFFF9B1840F0000,0x8BB9D68B48,0xFC62E9FFFF3F8FE8,0x48FF83CF8B41FFFF,0xC181C1950FD68B48,0xFF71E3E800080084,0x8B48FFFFFC46E9FF,0xD0888B000001C881,0xFE1BA0F48000000,0xE900000006BB4673,0xF0458D48FFFFFC35,0x80010001382444C7,0x4D8D4C3024448948,0x4C00080003B84148,0xADE801B220247C89,0x1B850FC08400011D,0x1BBAFFFFFC,0xFFFFFBE1E9CE8B49,0x740000011CBE3845,0x3DFFFFF800828D1A,0x8B490D77000003FF,0xDFE9FFFF64E6E8CE,0x61E8CE8B49FFFFFC,0x4C1074C0840002DE,0x2AEE8CE8B49C68B,0x8BFFFFFCC3E90003,0xB70FFFFF3FB6E8CF,0x236600003000BAC8,0x3B6600002000BACA,0x850FCE8B49D78BCA,0xE8C68B4CFFFFF834,0xFFFC91E9000BED70,0x80000B9D68B48FF,0xB70FFFFF7106E800,0xFB65850FC08566D8,0x1C88E8B49FFFF,0x31EB00094AC6E800,0x1017B82C74DB8566,0xB82274D83B660000,0x74D83B6600001007,0xD1446C74918,0x894D011046C64100,0x1E06C741207E,0xB70F60245C8D4C00,0x738B49305B8B49C3,0x5E415F41E38B4940,0xCCCCCCC35D5F5C41,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0x740300000EE8B983,0xCCC301B0C3C03203,0xCCCCCCCCCCCCCCCC,0xCCCCCCCCCCCCCCCC,0xA1688D4855C48B48,0x48000000C0EC8148,0x251C8B4865F05889,0x9153D8300000000,0x48E870894803003D,0x8D48E0788948F18B,0x60894CFFFFF700B9,0xC870894CE28B44D8,0x90BF8B4CC078894C,0xD00B78D4D000001,0x78838B480F750000,0x848880F0000084,0x1C587C6010000,0x310F28438B4C0000,0xF6D00B4820E2C148,0x840F04003D686A05,0x48C08B4900000123,0xC18B4DCA8B4CE2F7,0xF00019008832B4C,0x190C88B8B4831,0x48C20B4820E2C148,0x90088B894C584303,0x1901083014C0001,0x190C883894800,0x90D0830148C12B48,0x8D49B74D8D480001,0x438948000003E881,0x7080C738438B4850,0xE800000017000001,0xB7458B44000005E4,0xC191DFFDF400B948,0x3345C8B70F4508EC,0x2A0447C7CC,0x24A48B4CC9A30F4C,0xE5E80873000000A0,0xD041084788000CFB,0xC9854500000210A6,0x83410000034C840F,0xBB840F20F9,0x292840F01F98341,0x840F12F983410000,0xCF98341000002FA,0x834100000222840F,0x434840F28F9,0x28A850F07F98341,0xFE6EE8CF8B490000,0x5DCA850FC084FFFF,0x334510468B490005,0x128908BCE8B49C0,0x490EE8FBE2830000,0x1FCA683410002,0xC61EE8CF8B48FB00,0x8000000154E9FFFF,0x840F000043FF923D,0x24AC894C0000019D,0x4D2D8B4C00000098,0xE5E8CD8B49003D02,0x8B49C88B48FFFE62,0x490003D039E87045,0x9680000000C0BD81,0xAA850FC08B4C0098,0xBAE9D08B48000001,0x8D4C068B48000001,0xCF8B4801B0416F4D,0x8708B4410588B48,0xE3C148008BD68B41,0xFFF027E8D80B4820,0xD9850FC08566FF,0x6F4538CF8B480000,0x8B4C00055BCA850F,0xFFF077E8D68B41C3,0xB9850FC08566FF,0x3D669C058B0000,0x55BC4850F01A8,0xD9780F0000681EBB,0x83A025048B4865,0x34C084FB60F4400,0x190888B48C9,0x8000000D00C18148,0x55BA8850F001879,0xA8003D665D058B00,0xB800055BB0850F01,0x48C1780F00004816,0xC1D233C18BF74D89,0x90878B4801A810E8,0xFCA450F66000001,0xD10808B48C9B7,0x808B4803E9C14800,0x48C8234800000110,0x272830F0AE1BA0F,0x894CC74D8D480000,0x48000055E9E8C74D,0x2907C7674D8D,0x6583FFFFEF32E800
					};
					memcpy(g_HyperV_trap, trap_bytes, sizeof(trap_bytes));

					for (int idx = 0; idx < PAGE_SIZE / sizeof(u64); idx++)
						g_HyperV_protect[idx]		= 0xFFFFFFFFFFFFFFFFull;

					for (int idx = 0; idx < kHyperVHiddenPayloadPageCount * PAGE_SIZE / sizeof(u64); idx++)
						g_HyperV_trap[idx + 0x400]	= 0xCCCCCCCCCCCCCCCCull;
				}

				data.HyperV_checksum = calculate_checksum(&g_HyperV_trap[156]);

				pa_t protect_pa = pa_t::from_va(g_HyperV_protect);
				auto align_trap_pa = pa_t::from_va(g_HyperV_trap).value() & ept_pd_t::mask;
				vp.ept().split_2mb_to_4kb(align_trap_pa, align_trap_pa);

				for (int idx = 0; idx < kHyperVTrapPageCount; idx++) {
					pa_t trap_pa = pa_t::from_va(&g_HyperV_trap[idx * PAGE_SIZE / sizeof(u64)]);

					if (align_trap_pa != (trap_pa.value() & ept_pd_t::mask)) {
						align_trap_pa = trap_pa.value() & ept_pd_t::mask;
						vp.ept().split_2mb_to_4kb(align_trap_pa, align_trap_pa);
					}

					vp.ept().map_4kb(
						trap_pa,
						protect_pa,
						epte_t::access_type::read_write_execute
					);
				}

				vmx::invept_single_context(vp.ept().ept_pointer());
				hvpp_trace("Map Hyper-V(%p) trap to protect page(%p)", g_HyperV_trap, g_HyperV_protect);
			}

			vp.guest_write_memory(trap_status, &reinterpret_cast<u8*>(g_HyperV_trap)[0x4de], 32);

			break;
		}

		default:
		{
			base_type::handle_execute_vmcall(vp);
			return;
		}
	}
}

void vmexit_custom_handler::handle_ept_violation(vcpu_t& vp) noexcept
{
	auto exit_qualification = vp.exit_qualification().ept_violation;
	auto guest_pa			= vp.exit_guest_physical_address();
	auto guest_va			= vp.exit_guest_linear_address();
	//auto exit_at			= vp.context().rip;s
	auto& data				= user_data(vp);

	auto guest_pa_aligned	= PAGE_ALIGN(guest_pa.value());
	auto& entry	= data.ept_hooks[reinterpret_cast<uint64_t>(guest_pa_aligned)];

	if (!entry.enabled) {
		hvpp_trace("EPT violation on non-hooked page PA: 0x%p", guest_pa.value());
		base_type::handle_ept_violation(vp);
		return;
	}

	if (exit_qualification.data_write | exit_qualification.data_read) {
		hvpp_trace("data_write LA: 0x%p PA: 0x%p", guest_va.value(), guest_pa.value());
		auto pte = vp.ept().map_4kb(
			entry.original_page,
			entry.read_write_page,
			epte_t::access_type::read_write
		);
		if (pte) pte->memory_type = static_cast<u64>(ia32::memory_type::write_back);
	}
	else {
		hvpp_trace("data_excute LA: 0x%p PA: 0x%p", guest_va.value(), guest_pa.value());
		auto pte = vp.ept().map_4kb(
			entry.original_page,
			entry.execute_page,
			epte_t::access_type::execute
		);
		if (pte) pte->memory_type = static_cast<u64>(ia32::memory_type::write_back);
	}

	vmx::invept_single_context(vp.ept().ept_pointer());
	vp.suppress_rip_adjust();
}

vmexit_custom_handler::per_vcpu_data::per_vcpu_data() noexcept : 
	ept_hooks(hvpp_hashmap_t<uint64_t, ept_hook_info>(256, 'pamE')),
	inline_hooks(hvpp_hashmap_t<uint64_t, inline_hook_info>(256, 'pamI')),
	HyperV_checksum(0) {};

auto vmexit_custom_handler::user_data(vcpu_t& vp) noexcept -> per_vcpu_data&
{
	return *reinterpret_cast<per_vcpu_data*>(vp.user_data());
}

void free_hyperv_trap_pages() noexcept
{
	if (g_HyperV_trap) {
		MmFreeContiguousMemory(g_HyperV_trap);
		g_HyperV_trap = nullptr;
	}

	if (g_HyperV_protect) {
		MmFreeContiguousMemory(g_HyperV_protect);
		g_HyperV_protect = nullptr;
	}
}
