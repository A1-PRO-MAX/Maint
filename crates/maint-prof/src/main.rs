//! Non-production developer profiler binary wrapping `maint_cli::run_cli_entrypoint()`
//! with DHAT-v2 allocation capture (`MAINT_DHAT_OUT`) and Chrome Trace recording (`MAINT_TRACE_OUT`).

mod alloc_prof;
mod trace_chrome;

#[global_allocator]
static GLOBAL_ALLOCATOR: alloc_prof::DhatSystemAlloc = alloc_prof::DhatSystemAlloc;

fn main() {
    let dhat_guard = std::env::var_os("MAINT_DHAT_OUT")
        .filter(|v| !v.is_empty())
        .map(|_| alloc_prof::DhatSessionGuard::from_env());
    let trace_guard = std::env::var_os("MAINT_TRACE_OUT")
        .filter(|v| !v.is_empty())
        .map(|_| trace_chrome::ChromeTraceGuard::from_env());

    let code = {
        let _span = trace_chrome::ChromeSpan::enter("cli.entrypoint", "cli");
        maint_cli::run_cli_entrypoint()
    };

    drop(dhat_guard);
    drop(trace_guard);
    if code != 0 {
        std::process::exit(code);
    }
}
