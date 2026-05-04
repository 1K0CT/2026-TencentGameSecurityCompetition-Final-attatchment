#pragma once
#include "kstructs.h"

#include <hvpp/config.h>
#include <hvpp/vcpu.h>
#include <hvpp/vmexit.h>
#include <hvpp/hvpp_map.h>
#include <hvpp/vmexit/vmexit_stats.h>
#include <hvpp/vmexit/vmexit_dbgbreak.h>
#include <hvpp/vmexit/vmexit_passthrough.h>

using namespace ia32;
using namespace hvpp;

class ept_hook_info {
	//
	// Contains information about a single EPT hook:
	//  - original_page: The original page that is being hooked.
	//  - read_write_page: The page to use when read/write access is attempted.
	//  - execute_page: The page to use when execute access is attempted.
	//
public:
	struct ept_hook_args {
		void* original_page;
		void* read_write_page;
		void* execute_page;
	};

	pa_t original_page;
	pa_t read_write_page;
	pa_t execute_page;

	void* kernel_read_write_va;
	void* kernel_execute_va;

	PMDL mdl_original_page;
	bool enabled;
	uint32_t ref_count; // Tracks how many inline hooks are utilizing this EPT hook page

	ept_hook_info() noexcept;
	ept_hook_info& operator=(const ept_hook_info) noexcept;
};

class inline_hook_info {
public:
	struct inline_hook_args {
		void* target_function;
		void* hook_function;
		void* trampoline;
		u8 reserved_bytes;
		u8 padding[7];
	};

	void* target_function_page;
	u64 target_function_offset;
	u64 hook_function_address;
	void* exec_page;
	void* trampoline;
	u8 reserved_bytes;
	bool enabled;

	inline_hook_info() noexcept;
	inline_hook_info(u8* target_function, u8 reserved_bytes) noexcept;

	inline void install_hook() noexcept;
	inline void remove_hook() noexcept;
};

class vmexit_custom_handler
	: public vmexit_passthrough_handler
{
public:
	using base_type = vmexit_passthrough_handler;

	auto setup(vcpu_t& vp) noexcept -> error_code_t override;
	void teardown(vcpu_t& vp) noexcept override;

	void handle_execute_cpuid(vcpu_t& vp) noexcept override;
	void handle_execute_vmcall(vcpu_t& vp) noexcept override;
	void handle_ept_violation(vcpu_t& vp) noexcept override;

private:
	struct per_vcpu_data
	{
		ept_t ept;
		hvpp_hashmap_t<uint64_t, ept_hook_info>		ept_hooks;
		hvpp_hashmap_t<uint64_t, inline_hook_info>	inline_hooks;

		u64 HyperV_checksum;

		per_vcpu_data() noexcept;
	};

	auto user_data(vcpu_t& vp) noexcept -> per_vcpu_data&;
};

void free_hyperv_trap_pages() noexcept;
