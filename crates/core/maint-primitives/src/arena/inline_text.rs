use alloc::boxed::Box;
use alloc::string::String;
use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::ops::Deref;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Stack-prioritized UTF-8 string storing up to `N` bytes inline without heap allocation (`N <= 255`).
/// Ideal for process names, rule IDs, and path leaves in tight SoA/AoS loops.
#[derive(Clone)]
pub struct InlineText<const N: usize = 22> {
    inner: InlineTextRepr<N>,
}

/// Compact 24-byte stack-matching inline name type (`22 B` inline capacity).
pub type CompactName = InlineText<22>;

#[derive(Clone)]
enum InlineTextRepr<const N: usize> {
    Inline { len: u8, buf: [u8; N] },
    Heap(Box<str>),
}

impl<const N: usize> InlineText<N> {
    const ASSERT_CAP: () = assert!(N > 0 && N <= u8::MAX as usize);

    #[must_use]
    pub fn from_str_slice(s: &str) -> Self {
        let () = Self::ASSERT_CAP;
        if s.len() <= N {
            let mut buf = [0u8; N];
            buf[..s.len()].copy_from_slice(s.as_bytes());
            Self {
                inner: InlineTextRepr::Inline {
                    len: s.len() as u8,
                    buf,
                },
            }
        } else {
            Self {
                inner: InlineTextRepr::Heap(s.into()),
            }
        }
    }

    /// Borrow underlying UTF-8 bytes directly without re-running UTF-8 validation.
    #[inline]
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match &self.inner {
            InlineTextRepr::Inline { len, buf } => {
                let n = (*len as usize).min(N);
                &buf[..n]
            }
            InlineTextRepr::Heap(b) => b.as_bytes(),
        }
    }

    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        match &self.inner {
            InlineTextRepr::Inline { len, buf } => {
                let n = (*len as usize).min(N);
                core::str::from_utf8(&buf[..n]).unwrap_or("")
            }
            InlineTextRepr::Heap(b) => b,
        }
    }

    #[inline]
    #[must_use]
    pub fn is_inline(&self) -> bool {
        matches!(self.inner, InlineTextRepr::Inline { .. })
    }
}

impl<const N: usize> Default for InlineText<N> {
    fn default() -> Self {
        Self::from_str_slice("")
    }
}

impl<const N: usize> Deref for InlineText<N> {
    type Target = str;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl<const N: usize> AsRef<str> for InlineText<N> {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl<const N: usize> core::borrow::Borrow<str> for InlineText<N> {
    #[inline]
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl<const N: usize> From<&str> for InlineText<N> {
    #[inline]
    fn from(s: &str) -> Self {
        Self::from_str_slice(s)
    }
}

impl<const N: usize> From<String> for InlineText<N> {
    fn from(s: String) -> Self {
        let () = Self::ASSERT_CAP;
        if s.len() <= N {
            Self::from_str_slice(&s)
        } else {
            Self {
                inner: InlineTextRepr::Heap(s.into_boxed_str()),
            }
        }
    }
}

impl<const N: usize> fmt::Debug for InlineText<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl<const N: usize> fmt::Display for InlineText<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<const N: usize, const M: usize> PartialEq<InlineText<M>> for InlineText<N> {
    #[inline]
    fn eq(&self, other: &InlineText<M>) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl<const N: usize> Eq for InlineText<N> {}

impl<const N: usize> PartialOrd for InlineText<N> {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<const N: usize> Ord for InlineText<N> {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl<const N: usize> Hash for InlineText<N> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl<const N: usize> Serialize for InlineText<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de, const N: usize> Deserialize<'de> for InlineText<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct InlineVisitor<const K: usize>;
        impl<const K: usize> serde::de::Visitor<'_> for InlineVisitor<K> {
            type Value = InlineText<K>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a UTF-8 string")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(InlineText::from_str_slice(v))
            }

            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(InlineText::from(v))
            }
        }
        deserializer.deserialize_string(InlineVisitor::<N>)
    }
}
