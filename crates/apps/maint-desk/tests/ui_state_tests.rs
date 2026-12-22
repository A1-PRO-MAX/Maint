//! Page-state tests for bounded tool/report list pagination.

use maint_desk::pages::m0::state::{DEFAULT_TOOL_PAGE_SIZE, M0PageState, PageCursor};

#[test]
fn default_tool_window_is_bounded_and_navigates_pages() {
    let mut state = M0PageState::default();
    assert_eq!(state.tool_page_count(10), 3);
    assert_eq!(state.tool_window(10), 0..DEFAULT_TOOL_PAGE_SIZE);
    assert!(state.next_tools(10));
    assert_eq!(state.tool_window(10), 4..8);
    assert!(state.next_tools(10));
    assert_eq!(state.tool_window(10), 8..10);
    assert!(!state.next_tools(10));
    assert_eq!(state.tool_page(10), 2);
    assert!(state.previous_tools(10));
    assert_eq!(state.tool_page(10), 1);
}

#[test]
fn empty_and_shrunk_lists_are_clamped() {
    let mut state = M0PageState::default();
    assert_eq!(state.tool_page_count(0), 1);
    assert_eq!(state.tool_window(0), 0..0);
    assert!(!state.next_tools(0));
    assert!(!state.previous_tools(0));

    let mut cursor = PageCursor::new(4);
    assert!(cursor.next(10));
    assert!(cursor.next(10));
    assert_eq!(cursor.page(10), 2);
    cursor.clamp(3);
    assert_eq!(cursor.page(3), 0);
    assert_eq!(cursor.bounds(3), 0..3);
}

#[test]
fn page_size_is_at_least_one_and_custom_size_works() {
    let cursor = PageCursor::new(0);
    assert_eq!(cursor.page_size(), 1);
    assert_eq!(cursor.page_count(2), 2);
    let custom = PageCursor::new(2);
    assert_eq!(custom.bounds(5), 0..2);
    assert_eq!(custom.page_count(5), 3);
}
