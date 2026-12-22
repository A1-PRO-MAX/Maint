//! M0 page state, pagination logic, and snapshot change summaries.

use crate::backend::{CatalogDiff, DiscoveryDiff, EngineSnapshot, LastOperationCache};
use std::ops::Range;

/// Default number of tool cards shown on one M0 page.
pub const DEFAULT_TOOL_PAGE_SIZE: usize = 4;

/// Reusable page cursor for bounded lists such as tools and future reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageCursor {
    page: usize,
    page_size: usize,
}

impl Default for PageCursor {
    fn default() -> Self {
        Self::new(DEFAULT_TOOL_PAGE_SIZE)
    }
}

impl PageCursor {
    #[must_use]
    pub fn new(page_size: usize) -> Self {
        Self {
            page: 0,
            page_size: page_size.max(1),
        }
    }

    #[must_use]
    pub fn page_size(&self) -> usize {
        self.page_size
    }

    #[must_use]
    pub fn page_count(&self, total: usize) -> usize {
        total.div_ceil(self.page_size).max(1)
    }

    #[must_use]
    pub fn page(&self, total: usize) -> usize {
        self.page.min(self.page_count(total).saturating_sub(1))
    }

    #[must_use]
    pub fn bounds(&self, total: usize) -> Range<usize> {
        let page = self.page(total);
        let start = page.saturating_mul(self.page_size);
        let end = start.saturating_add(self.page_size).min(total);
        start..end
    }

    /// Move one page forward; returns whether the visible page changed.
    pub fn next(&mut self, total: usize) -> bool {
        let last = self.page_count(total).saturating_sub(1);
        let current = self.page(total);
        if current < last {
            self.page = current + 1;
            true
        } else {
            self.page = current;
            false
        }
    }

    /// Move one page backward; returns whether the visible page changed.
    pub fn previous(&mut self, total: usize) -> bool {
        let current = self.page(total);
        if current > 0 {
            self.page = current - 1;
            true
        } else {
            self.page = current;
            false
        }
    }

    /// Clamp the stored page after the list length changes.
    pub fn clamp(&mut self, total: usize) {
        self.page = self.page(total);
    }
}

/// M0 page-specific state; the global engine event state remains in `app.rs`.
#[derive(Debug, Clone, Default)]
pub struct M0PageState {
    tools: PageCursor,
}

impl M0PageState {
    #[must_use]
    pub fn tool_window(&self, total: usize) -> Range<usize> {
        self.tools.bounds(total)
    }

    pub fn next_tools(&mut self, total: usize) -> bool {
        self.tools.next(total)
    }

    pub fn previous_tools(&mut self, total: usize) -> bool {
        self.tools.previous(total)
    }

    pub fn clamp_tools(&mut self, total: usize) {
        self.tools.clamp(total);
    }

    #[must_use]
    pub fn tool_page(&self, total: usize) -> usize {
        self.tools.page(total)
    }

    #[must_use]
    pub fn tool_page_count(&self, total: usize) -> usize {
        self.tools.page_count(total)
    }
}

/// Tool/discovery changes between the previous snapshot or cached discovery and the current one.
#[derive(Clone, Default)]
pub struct ContractChanges {
    pub tools: CatalogDiff,
    pub discovery: DiscoveryDiff,
}

impl ContractChanges {
    #[must_use]
    pub fn between_snapshots(previous: &EngineSnapshot, current: &EngineSnapshot) -> Self {
        Self {
            tools: CatalogDiff::between(&previous.contracts, &current.contracts),
            discovery: DiscoveryDiff::between(&previous.discovery, &current.discovery),
        }
    }

    #[must_use]
    pub fn between_cache(cached: &LastOperationCache, current: &EngineSnapshot) -> Self {
        Self {
            tools: CatalogDiff::between(&cached.tools, &current.contracts),
            discovery: DiscoveryDiff::between(&cached.discovery, &current.discovery),
        }
    }
}
