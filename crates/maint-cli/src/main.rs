#![forbid(unsafe_code)]

#[cfg(feature = "dhat-heap")]
#[global_allocator]
static GLOBAL_ALLOCATOR: maint_core::alloc_prof::DhatSystemAlloc =
    maint_core::alloc_prof::DhatSystemAlloc;

#[cfg(all(feature = "mimalloc-alloc", not(feature = "dhat-heap")))]
#[global_allocator]
static GLOBAL_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() {
    #[cfg(feature = "dhat-heap")]
    let dhat_guard = maint_core::alloc_prof::DhatSessionGuard::from_env();
    #[cfg(feature = "trace-chrome")]
    let trace_guard = maint_core::trace_chrome::ChromeTraceGuard::from_env();

    let code = maint_cli::run_cli_entrypoint();
    #[cfg(feature = "dhat-heap")]
    drop(dhat_guard);
    #[cfg(feature = "trace-chrome")]
    drop(trace_guard);
    if code != 0 {
        std::process::exit(code);
    }
}
