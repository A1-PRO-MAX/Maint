# Embedded Maint Desk UI font

`NotoSansSC-UI-Subset.ttf` is a minimal subset of **Noto Sans SC Regular**,
licensed under the SIL Open Font License 1.1 (see `OFL.txt`).

- Source family: Noto Sans SC Regular (`NotoSansSC-Regular`, `wght=400`)
- Origin: Google Fonts text-subset endpoint for `font-family=Noto Sans SC`
- Coverage: printable ASCII `U+0020..U+007E` plus all 259 non-ASCII
  characters currently present in `src/**/*.rs` (Chinese UI strings and
  punctuation)
- Size: 81,568 bytes; 354 cmap entries / 390 glyphs
- The font is embedded with `iced::application(...).font(...)` and used as the
  application default font; no runtime download or system font dependency.

If new UI text introduces Chinese characters outside this set, regenerate the
subset from the same family (for example with Google Fonts' `text=` parameter
or `pyftsubset`), replace this TTF, update the counts above, and keep the OFL
license with the font.
