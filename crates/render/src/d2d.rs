//! The Direct2D/DirectWrite backend.
//!
//! One `Renderer` draws into one window. Fonts (text formats and cell
//! metrics) are cached per family, size and DPI; each cached font gets its
//! own glyph atlas on the current render target. Glyphs are rasterised into
//! the atlas once, in grayscale, and drawn per cell as an opacity mask in the
//! cell's foreground colour, so one atlas serves every colour and theme.
//!
//! With ligatures on, runs of neighbouring cells are shaped together with
//! DirectWrite's text analyzer (see [`crate::ligature`]); a ligature goes
//! into the atlas as one glyph run that spans its cells.

// Direct2D and DirectWrite are COM APIs; every unsafe block below is a direct
// call on an interface this module created and owns.
#![allow(unsafe_code)]

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fmt;

use windows::Win32::Foundation::{D2DERR_RECREATE_TARGET, E_FAIL, HWND};
use windows::Win32::Graphics::Direct2D::Common::{
    D2D_RECT_F, D2D_SIZE_F, D2D_SIZE_U, D2D1_ALPHA_MODE_IGNORE, D2D1_ALPHA_MODE_PREMULTIPLIED,
    D2D1_COLOR_F, D2D1_PIXEL_FORMAT,
};
use windows::Win32::Graphics::Direct2D::{
    D2D1_ANTIALIAS_MODE_ALIASED, D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, D2D1_BITMAP_PROPERTIES,
    D2D1_COMPATIBLE_RENDER_TARGET_OPTIONS_NONE, D2D1_DRAW_TEXT_OPTIONS_CLIP,
    D2D1_FACTORY_TYPE_SINGLE_THREADED, D2D1_FEATURE_LEVEL_DEFAULT,
    D2D1_HWND_RENDER_TARGET_PROPERTIES, D2D1_INTERPOLATION_MODE_HIGH_QUALITY_CUBIC,
    D2D1_OPACITY_MASK_CONTENT_TEXT_NATURAL, D2D1_PRESENT_OPTIONS_RETAIN_CONTENTS,
    D2D1_RENDER_TARGET_PROPERTIES, D2D1_RENDER_TARGET_TYPE_DEFAULT, D2D1_RENDER_TARGET_USAGE_NONE,
    D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE, D2D1CreateFactory, ID2D1Bitmap, ID2D1BitmapRenderTarget,
    ID2D1DeviceContext, ID2D1Factory, ID2D1HwndRenderTarget, ID2D1RenderTarget,
    ID2D1SolidColorBrush, ID2D1StrokeStyle,
};
use windows::Win32::Graphics::DirectWrite::{
    DWRITE_FACTORY_TYPE_SHARED, DWRITE_FONT_METRICS, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE,
    DWRITE_FONT_STYLE_ITALIC, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_WEIGHT,
    DWRITE_FONT_WEIGHT_BOLD, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_GLYPH_METRICS, DWRITE_GLYPH_OFFSET,
    DWRITE_GLYPH_RUN, DWRITE_LINE_BREAKPOINT, DWRITE_LINE_SPACING_METHOD_UNIFORM,
    DWRITE_MEASURING_MODE_NATURAL, DWRITE_READING_DIRECTION,
    DWRITE_READING_DIRECTION_LEFT_TO_RIGHT, DWRITE_SCRIPT_ANALYSIS,
    DWRITE_SHAPING_GLYPH_PROPERTIES, DWRITE_SHAPING_TEXT_PROPERTIES, DWRITE_WORD_WRAPPING_NO_WRAP,
    DWriteCreateFactory, IDWriteFactory, IDWriteFontCollection, IDWriteFontFace,
    IDWriteNumberSubstitution, IDWriteTextAnalysisSink, IDWriteTextAnalysisSink_Impl,
    IDWriteTextAnalysisSource, IDWriteTextAnalysisSource_Impl, IDWriteTextAnalyzer,
    IDWriteTextFormat,
};
use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_A8_UNORM, DXGI_FORMAT_B8G8R8A8_UNORM};
use windows::core::{BOOL, Error, HSTRING, Interface, PCWSTR, Result, w};
use windows_core::{ComObject, OutRef, Ref, implement};
use windows_numerics::Vector2;

use crate::atlas::{AtlasPacker, Slot};
use crate::cell::{Cell, Flags, Rgb};
use crate::cursor::{Cursor, CursorShape};
use crate::font::{CellMetrics, DesignMetrics, FontSpec};
use crate::grid::Grid;
use crate::ligature::{self, Piece};
use crate::theme::Theme;

/// Monospace families tried, in order, when a pane's family is missing.
/// Courier New ships with every Windows version.
const FALLBACK_FAMILIES: [&str; 3] = ["Cascadia Mono", "Consolas", "Courier New"];

/// Atlas texture side, in pixels; 4 MB at one byte per pixel.
const ATLAS_SIDE: u32 = 2048;

/// Shaped runs remembered per font before the memory starts over.
const SHAPED_MAX: usize = 4096;

const TRANSPARENT: D2D1_COLOR_F = D2D1_COLOR_F {
    r: 0.0,
    g: 0.0,
    b: 0.0,
    a: 0.0,
};
const WHITE: D2D1_COLOR_F = D2D1_COLOR_F {
    r: 1.0,
    g: 1.0,
    b: 1.0,
    a: 1.0,
};

/// A rectangle in client-area pixels.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PixelRect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

/// One pane to draw: its cells and how it wants them to look.
#[derive(Debug)]
pub struct PaneView<'a> {
    pub grid: &'a Grid,
    pub font: &'a FontSpec,
    pub theme: &'a Theme,
    /// The area the pane owns, padding included.
    pub rect: PixelRect,
    /// Top-left corner of cell (0, 0).
    pub origin: (i32, i32),
    pub cursor: Option<Cursor>,
    /// Redraw every row and the padding, not only the grid's dirty rows.
    pub full: bool,
    /// A picture to show instead of the cells (with the `images` feature;
    /// without it the cells are drawn).
    pub image: Option<crate::Image<'a>>,
    /// Join programming ligatures (`->`, `!=`, `===`) in fonts that have
    /// them. Cells keep their places; see [`crate::ligature`].
    pub ligatures: bool,
    /// See-through shapes over the rows (the hover scroll bar). Each is
    /// drawn only over the rows this frame repaints, which always start
    /// from a clean background: so a shape never darkens by being drawn
    /// twice. Whoever moves one repaints the rows it left and enters.
    pub overlays: &'a [Overlay],
    /// Pictures the host printed that are drawn apart from their cells:
    /// zoomed (Ctrl+wheel) or selected. Their cells are left blank and
    /// each is drawn whole over the rows this frame repaints, as the
    /// overlays are; whoever moves one repaints the rows it left and
    /// enters.
    pub placed: &'a [PlacedPicture],
}

/// A picture drawn at a place of its own instead of over its cells.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PlacedPicture {
    pub key: u32,
    pub left: f32,
    pub top: f32,
    pub right: f32,
    pub bottom: f32,
    /// The selection outline's colour, when the picture is selected.
    pub outline: Option<Rgb>,
}

/// A see-through rectangle over a pane's rows.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Overlay {
    pub rect: PixelRect,
    pub colour: Rgb,
    /// 0 (invisible) to 1 (opaque).
    pub alpha: f32,
}

/// Result of a draw call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frame {
    Presented,
    /// The GPU device was lost. The renderer has dropped its device
    /// resources; invalidate the window and draw again.
    Lost,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct FontKey {
    family: String,
    size_milli_pt: u32,
    dpi: u32,
}

impl FontKey {
    fn new(spec: &FontSpec, dpi: u32) -> Self {
        Self {
            family: spec.family.clone(),
            size_milli_pt: (spec.size_pt * 1000.0).round() as u32,
            dpi,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct GlyphKey {
    ch: char,
    /// Combining marks drawn with `ch`; empty (and unallocated) for most.
    marks: String,
    /// Index into `Font::formats`: bit 0 bold, bit 1 italic.
    style: u8,
    wide: bool,
    /// A ligature: shaped glyphs spanning several cells, drawn instead of
    /// `ch`.
    piece: Option<Box<Piece>>,
}

impl GlyphKey {
    fn of(cell: &Cell, grid: &Grid) -> Self {
        Self {
            ch: cell.ch,
            marks: grid.cluster(cell).to_owned(),
            style: style_of(cell),
            wide: cell.flags.contains(Flags::WIDE),
            piece: None,
        }
    }

    /// A ligature's key. Its place in the run is left out, so the same
    /// ligature anywhere shares one atlas slot; the row plan places it.
    fn piece(style: u8, mut piece: Piece) -> Self {
        piece.start = 0;
        Self {
            ch: ' ',
            marks: String::new(),
            style,
            wide: false,
            piece: Some(Box::new(piece)),
        }
    }

    /// The cells the glyph covers.
    fn cells(&self) -> u32 {
        match &self.piece {
            Some(p) => u32::try_from(p.width()).unwrap_or(1),
            None if self.wide => 2,
            None => 1,
        }
    }
}

/// Index into `Font::formats` and `Font::faces`: bit 0 bold, bit 1 italic.
fn style_of(cell: &Cell) -> u8 {
    let mut style = 0;
    if cell.flags.contains(Flags::BOLD) {
        style |= 1;
    }
    if cell.flags.contains(Flags::ITALIC) {
        style |= 2;
    }
    style
}

/// The glyphs of one row, by the cell each starts at.
type RowPlan = Vec<(usize, GlyphKey)>;

/// Device-independent font resources.
struct Font {
    /// Regular, bold, italic, bold italic.
    formats: [IDWriteTextFormat; 4],
    /// The same four, as faces for shaping and glyph runs.
    faces: [IDWriteFontFace; 4],
    metrics: CellMetrics,
    /// Ligature pieces of runs shaped before, by style and text.
    shaped: HashMap<(u8, String), Vec<Piece>>,
}

/// A glyph atlas for one font on the current render target.
struct Atlas {
    rt: ID2D1BitmapRenderTarget,
    bitmap: ID2D1Bitmap,
    ink: ID2D1SolidColorBrush,
    packer: AtlasPacker,
    slots: HashMap<GlyphKey, Slot>,
}

/// Device-dependent resources, rebuilt when the device is lost.
struct Target {
    rt: ID2D1HwndRenderTarget,
    brush: ID2D1SolidColorBrush,
    atlases: HashMap<FontKey, Atlas>,
    /// Pictures on the GPU by key, with their size.
    #[cfg(feature = "images")]
    images: HashMap<u64, (ID2D1Bitmap, u32, u32)>,
    /// Pictures the host printed into panes, on the GPU by key.
    pictures: HashMap<u32, ID2D1Bitmap>,
}

/// Draws panes of terminal cells into one window.
pub struct Renderer {
    hwnd: HWND,
    size: (u32, u32),
    factory: ID2D1Factory,
    dwrite: IDWriteFactory,
    fonts: HashMap<FontKey, Font>,
    target: Option<Target>,
    /// DirectWrite's shaper and how it names Latin script; `None` when
    /// either is missing, and ligatures are then not drawn.
    shaper: Option<(IDWriteTextAnalyzer, DWRITE_SCRIPT_ANALYSIS)>,
}

impl fmt::Debug for Renderer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Renderer")
            .field("size", &self.size)
            .field("fonts", &self.fonts.len())
            .field("has_target", &self.target.is_some())
            .finish_non_exhaustive()
    }
}

impl Renderer {
    /// A renderer for `hwnd`, whose client area is `width` x `height` pixels.
    pub fn new(hwnd: HWND, width: u32, height: u32) -> Result<Self> {
        // SAFETY: plain factory constructors with valid constant arguments.
        let (factory, dwrite) = unsafe {
            (
                D2D1CreateFactory::<ID2D1Factory>(D2D1_FACTORY_TYPE_SINGLE_THREADED, None)?,
                DWriteCreateFactory::<IDWriteFactory>(DWRITE_FACTORY_TYPE_SHARED)?,
            )
        };
        // SAFETY: plain constructor on our own factory.
        let shaper = unsafe { dwrite.CreateTextAnalyzer() }
            .ok()
            .and_then(|a| latin_script(&a).map(|s| (a, s)));
        Ok(Self {
            hwnd,
            size: (width, height),
            factory,
            dwrite,
            fonts: HashMap::new(),
            target: None,
            shaper,
        })
    }

    /// Cell geometry for `font` at `dpi`, loading the font if needed.
    pub fn metrics(&mut self, font: &FontSpec, dpi: u32) -> Result<CellMetrics> {
        let key = FontKey::new(font, dpi);
        if let Some(f) = self.fonts.get(&key) {
            return Ok(f.metrics);
        }
        let loaded = self.load_font(font, dpi)?;
        let metrics = loaded.metrics;
        self.fonts.insert(key, loaded);
        Ok(metrics)
    }

    /// Whether `family` is installed, so a menu can grey out the rest.
    /// A pane asking for a missing family gets the first fallback instead.
    pub fn has_family(&self, family: &str) -> bool {
        // SAFETY: DirectWrite queries with valid out-pointers to locals.
        unsafe {
            let mut collection: Option<IDWriteFontCollection> = None;
            if self
                .dwrite
                .GetSystemFontCollection(&mut collection, false)
                .is_err()
            {
                return false;
            }
            let Some(collection) = collection else {
                return false;
            };
            let (mut index, mut exists) = (0, BOOL(0));
            collection
                .FindFamilyName(&HSTRING::from(family), &mut index, &mut exists)
                .is_ok()
                && exists.as_bool()
        }
    }

    /// Drops every cached font and atlas, e.g. after a DPI change.
    pub fn clear_font_cache(&mut self) {
        self.fonts.clear();
        if let Some(t) = &mut self.target {
            t.atlases.clear();
        }
    }

    /// Follows a change of the window's client size.
    pub fn resize(&mut self, width: u32, height: u32) {
        self.size = (width, height);
        if let Some(t) = &self.target {
            let size = D2D_SIZE_U {
                width: width.max(1),
                height: height.max(1),
            };
            // SAFETY: valid pointer to a local size.
            if unsafe { t.rt.Resize(&size) }.is_err() {
                self.target = None;
            }
        }
    }

    /// Draws the window's panes, then `fills` (split dividers, the focus
    /// frame) over them. Pass every pane: if the render target had to be
    /// recreated, all of them are redrawn in full.
    pub fn draw(
        &mut self,
        panes: &[PaneView<'_>],
        fills: &[(PixelRect, Rgb)],
        dpi: u32,
    ) -> Result<Frame> {
        match self.draw_inner(panes, fills, dpi) {
            Err(e) if e.code() == D2DERR_RECREATE_TARGET => {
                self.target = None;
                Ok(Frame::Lost)
            }
            // A failure between BeginDraw and EndDraw (an image that would
            // not draw) leaves the target mid-draw; the next BeginDraw on
            // it would fail too. A fresh target redraws everything.
            Err(e) => {
                self.target = None;
                Err(e)
            }
            ok => ok,
        }
    }

    fn draw_inner(
        &mut self,
        panes: &[PaneView<'_>],
        fills: &[(PixelRect, Rgb)],
        dpi: u32,
    ) -> Result<Frame> {
        for p in panes {
            self.metrics(p.font, dpi)?;
        }
        let fresh = self.target.is_none();
        if fresh {
            self.target = Some(self.create_target()?);
        }

        // The glyphs of every row this frame draws, ligatures included.
        let mut plans: Vec<Vec<(usize, RowPlan)>> = Vec::with_capacity(panes.len());
        for p in panes {
            let key = FontKey::new(p.font, dpi);
            let rows = rows_to_draw(p, fresh)
                .map(|y| (y, self.plan_row(&key, p, y)))
                .collect();
            plans.push(rows);
        }
        let Some(target) = self.target.as_mut() else {
            return Err(Error::from(E_FAIL));
        };

        // Rasterise every glyph this frame needs, per atlas, before drawing:
        // an atlas that fills up is cleared, which must not happen mid-frame.
        let mut needed: HashMap<FontKey, Vec<GlyphKey>> = HashMap::new();
        for (p, rows) in panes.iter().zip(&plans) {
            needed.entry(FontKey::new(p.font, dpi)).or_default().extend(
                rows.iter()
                    .flat_map(|(_, g)| g.iter().map(|(_, k)| k.clone())),
            );
        }
        for (key, glyphs) in needed {
            let Some(font) = self.fonts.get(&key) else {
                continue;
            };
            let atlas = match target.atlases.entry(key) {
                Entry::Occupied(e) => e.into_mut(),
                Entry::Vacant(e) => e.insert(Atlas::new(&target.rt)?),
            };
            atlas.prepare(font, &glyphs)?;
        }

        let rt: &ID2D1RenderTarget = &target.rt;
        // SAFETY: drawing calls on our own target between Begin and EndDraw.
        unsafe {
            rt.BeginDraw();
            if fresh {
                let bg = panes
                    .first()
                    .map(|p| p.theme.background)
                    .unwrap_or_default();
                rt.Clear(Some(&color(bg)));
            }
        }
        #[cfg(feature = "images")]
        target
            .images
            .retain(|k, _| panes.iter().any(|p| p.image.is_some_and(|i| i.key == *k)));
        upload_pictures(rt, &mut target.pictures, panes)?;
        for (p, rows) in panes.iter().zip(&plans) {
            #[cfg(feature = "images")]
            if let Some(image) = &p.image {
                draw_image(rt, &target.brush, &mut target.images, image, p, fresh)?;
                continue;
            }
            let key = FontKey::new(p.font, dpi);
            if let (Some(font), Some(atlas)) = (self.fonts.get(&key), target.atlases.get(&key)) {
                draw_pane(
                    rt,
                    &target.brush,
                    atlas,
                    &target.pictures,
                    &font.metrics,
                    p,
                    (rows, fresh),
                );
            }
        }
        for (r, c) in fills {
            let r = rect(r.left as f32, r.top as f32, r.right as f32, r.bottom as f32);
            // SAFETY: drawing calls between Begin and EndDraw.
            unsafe {
                target.brush.SetColor(&color(*c));
                rt.FillRectangle(&r, &target.brush);
            }
        }
        // SAFETY: closes the BeginDraw above.
        unsafe { rt.EndDraw(None, None)? };
        Ok(Frame::Presented)
    }

    fn create_target(&self) -> Result<Target> {
        let props = D2D1_RENDER_TARGET_PROPERTIES {
            r#type: D2D1_RENDER_TARGET_TYPE_DEFAULT,
            pixelFormat: D2D1_PIXEL_FORMAT {
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                alphaMode: D2D1_ALPHA_MODE_IGNORE,
            },
            // 96 DPI makes one DIP one pixel; the renderer scales fonts by
            // the window's DPI itself so that cells stay whole pixels.
            dpiX: 96.0,
            dpiY: 96.0,
            usage: D2D1_RENDER_TARGET_USAGE_NONE,
            minLevel: D2D1_FEATURE_LEVEL_DEFAULT,
        };
        let hwnd_props = D2D1_HWND_RENDER_TARGET_PROPERTIES {
            hwnd: self.hwnd,
            pixelSize: D2D_SIZE_U {
                width: self.size.0.max(1),
                height: self.size.1.max(1),
            },
            // Keep the back buffer between frames so that only dirty rows
            // need drawing.
            presentOptions: D2D1_PRESENT_OPTIONS_RETAIN_CONTENTS,
        };
        // SAFETY: valid pointers to locals; the window outlives the renderer.
        unsafe {
            let rt = self.factory.CreateHwndRenderTarget(&props, &hwnd_props)?;
            // Opacity masks require aliased mode; cells are pixel-aligned.
            rt.SetAntialiasMode(D2D1_ANTIALIAS_MODE_ALIASED);
            let brush = rt.CreateSolidColorBrush(&WHITE, None)?;
            Ok(Target {
                rt,
                brush,
                atlases: HashMap::new(),
                #[cfg(feature = "images")]
                images: HashMap::new(),
                pictures: HashMap::new(),
            })
        }
    }

    fn load_font(&self, spec: &FontSpec, dpi: u32) -> Result<Font> {
        // SAFETY: DirectWrite queries with valid out-pointers to locals.
        unsafe {
            let mut collection: Option<IDWriteFontCollection> = None;
            self.dwrite
                .GetSystemFontCollection(&mut collection, false)?;
            let collection = collection.ok_or_else(|| Error::from(E_FAIL))?;

            let mut found = None;
            for name in std::iter::once(spec.family.as_str()).chain(FALLBACK_FAMILIES) {
                let name = HSTRING::from(name);
                let mut index = 0;
                let mut exists = BOOL(0);
                collection.FindFamilyName(&name, &mut index, &mut exists)?;
                if exists.as_bool() {
                    found = Some((name, index));
                    break;
                }
            }
            let (family_name, index) = found.ok_or_else(|| Error::from(E_FAIL))?;

            let family = collection.GetFontFamily(index)?;
            // A family without a bold or italic face gets a simulated one.
            let face = |weight: DWRITE_FONT_WEIGHT, style: DWRITE_FONT_STYLE| {
                family
                    .GetFirstMatchingFont(weight, DWRITE_FONT_STRETCH_NORMAL, style)?
                    .CreateFontFace()
            };
            let faces = [
                face(DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL)?,
                face(DWRITE_FONT_WEIGHT_BOLD, DWRITE_FONT_STYLE_NORMAL)?,
                face(DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_ITALIC)?,
                face(DWRITE_FONT_WEIGHT_BOLD, DWRITE_FONT_STYLE_ITALIC)?,
            ];
            let [face, ..] = &faces;
            let mut fm = DWRITE_FONT_METRICS::default();
            face.GetMetrics(&mut fm);
            let zero = u32::from('0');
            let mut glyph = 0u16;
            face.GetGlyphIndices(&zero, 1, &mut glyph)?;
            let mut gm = DWRITE_GLYPH_METRICS::default();
            face.GetDesignGlyphMetrics(&glyph, 1, &mut gm, false)?;

            let design = DesignMetrics {
                units_per_em: fm.designUnitsPerEm,
                ascent: fm.ascent,
                descent: fm.descent,
                line_gap: fm.lineGap,
                advance: gm.advanceWidth,
                underline_position: fm.underlinePosition,
                underline_thickness: fm.underlineThickness,
            };
            let metrics = CellMetrics::new(&design, spec.em_px(dpi));

            let format = |weight: DWRITE_FONT_WEIGHT, style: DWRITE_FONT_STYLE| {
                let f = self.dwrite.CreateTextFormat(
                    &family_name,
                    &collection,
                    weight,
                    style,
                    DWRITE_FONT_STRETCH_NORMAL,
                    metrics.em_px,
                    w!("en-us"),
                )?;
                f.SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP)?;
                // Pin the baseline so fallback fonts (CJK, symbols) line up
                // with the primary font instead of using their own ascent.
                f.SetLineSpacing(
                    DWRITE_LINE_SPACING_METHOD_UNIFORM,
                    metrics.height as f32,
                    metrics.baseline,
                )?;
                Ok::<_, Error>(f)
            };
            Ok(Font {
                formats: [
                    format(DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL)?,
                    format(DWRITE_FONT_WEIGHT_BOLD, DWRITE_FONT_STYLE_NORMAL)?,
                    format(DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_ITALIC)?,
                    format(DWRITE_FONT_WEIGHT_BOLD, DWRITE_FONT_STYLE_ITALIC)?,
                ],
                faces,
                metrics,
                shaped: HashMap::new(),
            })
        }
    }

    /// The glyphs to draw in row `y` of `pane`, by the cell each starts at.
    /// With ligatures on, the cells of a ligature share one glyph run.
    fn plan_row(&mut self, key: &FontKey, pane: &PaneView<'_>, y: usize) -> RowPlan {
        let Some(row) = pane.grid.row(y) else {
            return Vec::new();
        };
        let pieces = match (&self.shaper, self.fonts.get_mut(key)) {
            (Some(shaper), Some(font)) if pane.ligatures => ligatures(shaper, font, pane, y, row),
            _ => Vec::new(),
        };
        let mut out = Vec::new();
        let mut pieces = pieces.into_iter().peekable();
        let mut x = 0;
        while let Some(cell) = row.get(x) {
            if let Some((at, key)) = pieces.next_if(|(at, _)| *at == x) {
                x += (key.cells() as usize).max(1);
                out.push((at, key));
                continue;
            }
            if !cell.is_empty_glyph() {
                out.push((x, GlyphKey::of(cell, pane.grid)));
            }
            x += 1;
        }
        out
    }
}

/// The ligatures in `row`, by the cell each starts at, in order.
fn ligatures(
    shaper: &(IDWriteTextAnalyzer, DWRITE_SCRIPT_ANALYSIS),
    font: &mut Font,
    pane: &PaneView<'_>,
    y: usize,
    row: &[Cell],
) -> Vec<(usize, GlyphKey)> {
    let cursor = pane.cursor.filter(|c| c.y == y);
    // A run breaks at the cursor and wherever the style or colours change
    // (a selection, a search match, a prompt's colours).
    let runs = ligature::runs(row.len(), |x| {
        let cell = row.get(x)?;
        let plain = ligature::joins(cell.ch)
            && cell.cluster == 0
            && cell.picture.is_none()
            && !cell.flags.contains(Flags::WIDE)
            && !cell.flags.contains(Flags::WIDE_SPACER)
            && cursor.is_none_or(|c| c.x != x);
        plain.then(|| (style_of(cell), cell_colours(pane.theme, cursor, x, cell)))
    });
    let mut out = Vec::new();
    for run in runs {
        let Some(cells) = row.get(run.clone()) else {
            continue;
        };
        let Some(style) = cells.first().map(style_of) else {
            continue;
        };
        let text: String = cells.iter().map(|c| c.ch).collect();
        if !font.shaped.contains_key(&(style, text.clone())) {
            if font.shaped.len() >= SHAPED_MAX {
                font.shaped.clear();
            }
            let pieces = font
                .faces
                .get(usize::from(style))
                .map(|face| shape(shaper, face, &text))
                .unwrap_or_default();
            font.shaped.insert((style, text.clone()), pieces);
        }
        // A piece too wide for the atlas (huge text) stays plain cells.
        let fits = |p: &Piece| {
            u32::try_from(p.width()).is_ok_and(|w| w * font.metrics.width <= ATLAS_SIDE / 2)
        };
        if let Some(pieces) = font.shaped.get(&(style, text)) {
            out.extend(
                pieces
                    .iter()
                    .filter(|p| fits(p))
                    .map(|p| (run.start + p.start, GlyphKey::piece(style, p.clone()))),
            );
        }
    }
    out
}

/// Shapes `text` (printable ASCII) with the font's default features and
/// returns the pieces whose glyphs differ from the characters' own.
fn shape(
    (analyzer, script): &(IDWriteTextAnalyzer, DWRITE_SCRIPT_ANALYSIS),
    face: &IDWriteFontFace,
    text: &str,
) -> Vec<Piece> {
    let utf16: Vec<u16> = text.encode_utf16().collect();
    let codepoints: Vec<u32> = text.chars().map(u32::from).collect();
    let n = utf16.len();
    let (Ok(len), true) = (u32::try_from(n), n == codepoints.len()) else {
        return Vec::new();
    };
    let max = n * 3 / 2 + 16;
    let mut plain = vec![0u16; n];
    let mut map = vec![0u16; n];
    let mut text_props = vec![DWRITE_SHAPING_TEXT_PROPERTIES::default(); n];
    let mut glyphs = vec![0u16; max];
    let mut glyph_props = vec![DWRITE_SHAPING_GLYPH_PROPERTIES::default(); max];
    let mut count = 0u32;
    // SAFETY: every buffer holds the counts passed with it: `n` for the
    // text-sized ones, `max` for the glyph-sized ones. The script analysis
    // and the strings outlive the calls.
    let shaped = unsafe {
        face.GetGlyphIndices(codepoints.as_ptr(), len, plain.as_mut_ptr())
            .and_then(|()| {
                analyzer.GetGlyphs(
                    PCWSTR(utf16.as_ptr()),
                    len,
                    face,
                    false,
                    false,
                    script,
                    w!("en-us"),
                    None::<&IDWriteNumberSubstitution>,
                    None,
                    None,
                    0,
                    max as u32,
                    map.as_mut_ptr(),
                    text_props.as_mut_ptr(),
                    glyphs.as_mut_ptr(),
                    glyph_props.as_mut_ptr(),
                    &mut count,
                )
            })
    };
    // A character the font lacks would come from a fallback font; leave
    // such runs (and any shaping failure) to the plain cell glyphs.
    if shaped.is_err() || plain.contains(&0) {
        return Vec::new();
    }
    glyphs.truncate(count as usize);
    ligature::pieces(&plain, &glyphs, &map)
}

/// Asks DirectWrite which script analysis Latin text gets, which shaping
/// needs. Every character a ligature can hold is Latin or common script.
fn latin_script(analyzer: &IDWriteTextAnalyzer) -> Option<DWRITE_SCRIPT_ANALYSIS> {
    let probe = ComObject::new(ScriptProbe {
        text: "a".encode_utf16().collect(),
        found: std::cell::Cell::new(None),
    });
    let source: IDWriteTextAnalysisSource = probe.to_interface();
    let sink: IDWriteTextAnalysisSink = probe.to_interface();
    // SAFETY: both interfaces belong to `probe`, alive for the call.
    unsafe { analyzer.AnalyzeScript(&source, 0, 1, &sink) }.ok()?;
    probe.found.get()
}

/// A tiny text for `AnalyzeScript`, which also takes its answer.
#[implement(IDWriteTextAnalysisSource, IDWriteTextAnalysisSink)]
struct ScriptProbe {
    text: Vec<u16>,
    found: std::cell::Cell<Option<DWRITE_SCRIPT_ANALYSIS>>,
}

impl ScriptProbe_Impl {
    /// The text from `pos` on.
    fn rest(&self, pos: u32) -> &[u16] {
        self.text.get(pos as usize..).unwrap_or_default()
    }
}

/// Hands DirectWrite a piece of text through its out-pointers.
fn give(slice: &[u16], text: *mut *mut u16, len: *mut u32) -> Result<()> {
    if text.is_null() || len.is_null() {
        return Err(Error::from(E_FAIL));
    }
    // SAFETY: both pointers were checked and come from DirectWrite; the
    // text lives in the probe, which outlives the analysis.
    unsafe {
        *text = if slice.is_empty() {
            std::ptr::null_mut()
        } else {
            slice.as_ptr().cast_mut()
        };
        *len = u32::try_from(slice.len()).unwrap_or(0);
    }
    Ok(())
}

impl IDWriteTextAnalysisSource_Impl for ScriptProbe_Impl {
    fn GetTextAtPosition(&self, pos: u32, text: *mut *mut u16, len: *mut u32) -> Result<()> {
        give(self.rest(pos), text, len)
    }

    fn GetTextBeforePosition(&self, pos: u32, text: *mut *mut u16, len: *mut u32) -> Result<()> {
        give(self.text.get(..pos as usize).unwrap_or_default(), text, len)
    }

    fn GetParagraphReadingDirection(&self) -> DWRITE_READING_DIRECTION {
        DWRITE_READING_DIRECTION_LEFT_TO_RIGHT
    }

    fn GetLocaleName(&self, pos: u32, len: *mut u32, name: *mut *mut u16) -> Result<()> {
        if len.is_null() || name.is_null() {
            return Err(Error::from(E_FAIL));
        }
        // SAFETY: both pointers were checked; the name is a static string.
        unsafe {
            *len = u32::try_from(self.rest(pos).len()).unwrap_or(0);
            *name = w!("en-us").as_ptr().cast_mut();
        }
        Ok(())
    }

    fn GetNumberSubstitution(
        &self,
        pos: u32,
        len: *mut u32,
        substitution: OutRef<IDWriteNumberSubstitution>,
    ) -> Result<()> {
        if len.is_null() {
            return Err(Error::from(E_FAIL));
        }
        // SAFETY: the pointer was checked and comes from DirectWrite.
        unsafe { *len = u32::try_from(self.rest(pos).len()).unwrap_or(0) };
        substitution.write(None)
    }
}

impl IDWriteTextAnalysisSink_Impl for ScriptProbe_Impl {
    fn SetScriptAnalysis(
        &self,
        _pos: u32,
        _len: u32,
        analysis: *const DWRITE_SCRIPT_ANALYSIS,
    ) -> Result<()> {
        // SAFETY: DirectWrite passes a valid analysis or null.
        if let Some(a) = unsafe { analysis.as_ref() } {
            self.found.set(Some(*a));
        }
        Ok(())
    }

    fn SetLineBreakpoints(
        &self,
        _pos: u32,
        _len: u32,
        _breakpoints: *const DWRITE_LINE_BREAKPOINT,
    ) -> Result<()> {
        Ok(())
    }

    fn SetBidiLevel(&self, _pos: u32, _len: u32, _explicit: u8, _resolved: u8) -> Result<()> {
        Ok(())
    }

    fn SetNumberSubstitution(
        &self,
        _pos: u32,
        _len: u32,
        _substitution: Ref<IDWriteNumberSubstitution>,
    ) -> Result<()> {
        Ok(())
    }
}

impl Atlas {
    fn new(parent: &ID2D1HwndRenderTarget) -> Result<Self> {
        // SAFETY: resource creation on our own target with valid locals.
        unsafe {
            let side = ATLAS_SIDE.min(parent.GetMaximumBitmapSize());
            let dips = D2D_SIZE_F {
                width: side as f32,
                height: side as f32,
            };
            let pixels = D2D_SIZE_U {
                width: side,
                height: side,
            };
            let format = |format| D2D1_PIXEL_FORMAT {
                format,
                alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
            };
            // Alpha-only is a quarter of the memory; fall back to BGRA on
            // drivers that refuse it. Only the alpha channel is used.
            let rt = parent
                .CreateCompatibleRenderTarget(
                    Some(&dips),
                    Some(&pixels),
                    Some(&format(DXGI_FORMAT_A8_UNORM)),
                    D2D1_COMPATIBLE_RENDER_TARGET_OPTIONS_NONE,
                )
                .or_else(|_| {
                    parent.CreateCompatibleRenderTarget(
                        Some(&dips),
                        Some(&pixels),
                        Some(&format(DXGI_FORMAT_B8G8R8A8_UNORM)),
                        D2D1_COMPATIBLE_RENDER_TARGET_OPTIONS_NONE,
                    )
                })?;
            rt.SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);
            rt.SetAntialiasMode(D2D1_ANTIALIAS_MODE_ALIASED);
            let ink = rt.CreateSolidColorBrush(&WHITE, None)?;
            let bitmap = rt.GetBitmap()?;
            rt.BeginDraw();
            rt.Clear(Some(&TRANSPARENT));
            rt.EndDraw(None, None)?;
            Ok(Self {
                rt,
                bitmap,
                ink,
                packer: AtlasPacker::new(side, side),
                slots: HashMap::new(),
            })
        }
    }

    /// Makes sure every glyph in `keys` has a slot.
    fn prepare(&mut self, font: &Font, keys: &[GlyphKey]) -> Result<()> {
        if keys.iter().all(|k| self.slots.contains_key(k)) {
            return Ok(());
        }
        let (cw, ch) = (font.metrics.width, font.metrics.height);
        let mut evicted = false;
        let mut utf16: Vec<u16> = Vec::new();
        // SAFETY: drawing calls on our own atlas target between Begin and
        // EndDraw, with valid pointers to locals.
        unsafe {
            self.rt.BeginDraw();
            let mut i = 0;
            while let Some(key) = keys.get(i) {
                i += 1;
                if self.slots.contains_key(key) {
                    continue;
                }
                let width = cw * key.cells();
                let slot = match self.packer.alloc(width, ch) {
                    Some(slot) => slot,
                    None if !evicted => {
                        // Full: start over and re-rasterise this frame's glyphs.
                        evicted = true;
                        self.rt.Clear(Some(&TRANSPARENT));
                        self.packer.reset();
                        self.slots.clear();
                        i = 0;
                        continue;
                    }
                    // More distinct glyphs in one frame than fit; skip the rest.
                    None => continue,
                };
                let rect = slot_rect(&slot);
                self.rt
                    .PushAxisAlignedClip(&rect, D2D1_ANTIALIAS_MODE_ALIASED);
                self.rt.Clear(Some(&TRANSPARENT));
                if let Some(piece) = &key.piece {
                    if let Some(face) = font.faces.get(usize::from(key.style)) {
                        self.draw_piece(face, &font.metrics, piece, &rect);
                    }
                } else if let Some(format) = font.formats.get(usize::from(key.style)) {
                    utf16.clear();
                    let mut unit = [0u16; 2];
                    utf16.extend_from_slice(key.ch.encode_utf16(&mut unit));
                    utf16.extend(key.marks.encode_utf16());
                    self.rt.DrawText(
                        &utf16,
                        format,
                        &rect,
                        &self.ink,
                        D2D1_DRAW_TEXT_OPTIONS_CLIP,
                        DWRITE_MEASURING_MODE_NATURAL,
                    );
                }
                self.rt.PopAxisAlignedClip();
                self.slots.insert(key.clone(), slot);
            }
            self.rt.EndDraw(None, None)
        }
    }

    /// Draws a ligature's glyphs into its slot, one cell per character.
    fn draw_piece(
        &self,
        face: &IDWriteFontFace,
        m: &CellMetrics,
        piece: &Piece,
        slot: &D2D_RECT_F,
    ) {
        let advances: Vec<f32> = piece
            .cells
            .iter()
            .map(|c| f32::from(*c) * m.width as f32)
            .collect();
        let offsets = vec![DWRITE_GLYPH_OFFSET::default(); piece.glyphs.len()];
        let run = DWRITE_GLYPH_RUN {
            fontFace: std::mem::ManuallyDrop::new(Some(face.clone())),
            fontEmSize: m.em_px,
            glyphCount: u32::try_from(piece.glyphs.len()).unwrap_or(0),
            glyphIndices: piece.glyphs.as_ptr(),
            glyphAdvances: advances.as_ptr(),
            glyphOffsets: offsets.as_ptr(),
            isSideways: BOOL(0),
            bidiLevel: 0,
        };
        let origin = Vector2 {
            X: slot.left,
            Y: slot.top + m.baseline,
        };
        // SAFETY: drawing call inside the caller's BeginDraw; the arrays
        // hold `glyphCount` entries each and outlive the call.
        unsafe {
            self.rt
                .DrawGlyphRun(origin, &run, &self.ink, DWRITE_MEASURING_MODE_NATURAL);
        }
        drop(std::mem::ManuallyDrop::into_inner(run.fontFace));
    }
}

/// Rows of `pane` that this frame redraws.
fn rows_to_draw<'a>(pane: &'a PaneView<'_>, force: bool) -> impl Iterator<Item = usize> + 'a {
    let all = pane.full || force;
    (0..pane.grid.rows()).filter(move |y| all || pane.grid.is_dirty(*y))
}

/// Draws a pane's picture, uploading what changed first.
#[cfg(feature = "images")]
fn draw_image(
    rt: &ID2D1RenderTarget,
    brush: &ID2D1SolidColorBrush,
    images: &mut HashMap<u64, (ID2D1Bitmap, u32, u32)>,
    image: &crate::Image<'_>,
    pane: &PaneView<'_>,
    fresh: bool,
) -> Result<()> {
    use windows::Win32::Graphics::Direct2D::Common::D2D_RECT_U;
    let (w, h) = (image.width, image.height);
    let needed = (w as usize).saturating_mul(h as usize);
    if w == 0 || h == 0 || image.pixels.len() < needed {
        return Ok(());
    }
    let pitch = w * 4;
    let created = match images.get(&image.key) {
        Some((_, bw, bh)) if (*bw, *bh) == (w, h) => false,
        _ => {
            let props = D2D1_BITMAP_PROPERTIES {
                pixelFormat: D2D1_PIXEL_FORMAT {
                    format: DXGI_FORMAT_B8G8R8A8_UNORM,
                    alphaMode: D2D1_ALPHA_MODE_IGNORE,
                },
                dpiX: 96.0,
                dpiY: 96.0,
            };
            // SAFETY: `pixels` holds at least w*h u32s (checked above),
            // read with a pitch of one row.
            let bitmap = unsafe {
                rt.CreateBitmap(
                    D2D_SIZE_U {
                        width: w,
                        height: h,
                    },
                    Some(image.pixels.as_ptr().cast()),
                    pitch,
                    &props,
                )?
            };
            images.insert(image.key, (bitmap, w, h));
            true
        }
    };
    let Some((bitmap, ..)) = images.get(&image.key) else {
        return Ok(());
    };
    if !created && let Some((l, t, r, b)) = image.dirty {
        let (r, b) = (r.min(w), b.min(h));
        if l < r && t < b {
            let start = t as usize * w as usize + l as usize;
            if let Some(src) = image.pixels.get(start..) {
                let area = D2D_RECT_U {
                    left: l,
                    top: t,
                    right: r,
                    bottom: b,
                };
                // SAFETY: `src` starts at (l, t) and holds every row up to
                // `b` at this pitch, since the picture is w x h.
                unsafe { bitmap.CopyFromMemory(Some(&area), src.as_ptr().cast(), pitch)? };
            }
        }
    }
    // Rows Windows asked to repaint arrive as dirty grid rows.
    let whole = pane.full || fresh || created || pane.grid.any_dirty();
    if !whole && image.dirty.is_none() {
        return Ok(());
    }
    let area = (
        pane.rect.left,
        pane.rect.top,
        pane.rect.right,
        pane.rect.bottom,
    );
    let (l, t, r, b) = crate::fit(area, w, h);
    let bounds = rect(
        pane.rect.left as f32,
        pane.rect.top as f32,
        pane.rect.right as f32,
        pane.rect.bottom as f32,
    );
    let dest = rect(l as f32, t as f32, r as f32, b as f32);
    // SAFETY: drawing calls inside the caller's BeginDraw; the clip is
    // popped below.
    unsafe {
        rt.PushAxisAlignedClip(&bounds, D2D1_ANTIALIAS_MODE_ALIASED);
        if whole {
            brush.SetColor(&color(pane.theme.background));
            rt.FillRectangle(&bounds, brush);
        }
        rt.DrawBitmap(
            bitmap,
            Some(&dest),
            1.0,
            D2D1_BITMAP_INTERPOLATION_MODE_LINEAR,
            None,
        );
        rt.PopAxisAlignedClip();
    }
    Ok(())
}

/// Keeps on the GPU exactly the pictures the panes' grids show, creating
/// the new ones.
fn upload_pictures(
    rt: &ID2D1RenderTarget,
    bitmaps: &mut HashMap<u32, ID2D1Bitmap>,
    panes: &[PaneView<'_>],
) -> Result<()> {
    bitmaps.retain(|k, _| panes.iter().any(|p| p.grid.picture(*k).is_some()));
    for picture in panes.iter().flat_map(|p| p.grid.pictures()) {
        let (w, h) = (picture.width, picture.height);
        let needed = (w as usize).saturating_mul(h as usize);
        if bitmaps.contains_key(&picture.key) || w == 0 || h == 0 || picture.pixels.len() < needed {
            continue;
        }
        let props = D2D1_BITMAP_PROPERTIES {
            pixelFormat: D2D1_PIXEL_FORMAT {
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
            },
            dpiX: 96.0,
            dpiY: 96.0,
        };
        // SAFETY: `pixels` holds at least w*h u32s (checked above), read
        // with a pitch of one row.
        let created = unsafe {
            rt.CreateBitmap(
                D2D_SIZE_U {
                    width: w,
                    height: h,
                },
                Some(picture.pixels.as_ptr().cast()),
                w * 4,
                &props,
            )
        };
        // A picture the GPU cannot take (larger than its largest texture)
        // is left out; its cells show as blanks.
        if let Ok(bitmap) = created {
            bitmaps.insert(picture.key, bitmap);
        }
    }
    Ok(())
}

/// Draws the parts of pictures in `row`, a run of neighbouring cells of
/// one picture at a time.
fn draw_pictures(
    rt: &ID2D1RenderTarget,
    bitmaps: &HashMap<u32, ID2D1Bitmap>,
    grid: &Grid,
    row: &[Cell],
    (ox, top, cw, ch): (f32, f32, f32, f32),
    placed: &[PlacedPicture],
) {
    if !row.iter().any(|c| c.picture.is_some()) {
        return;
    }
    // Every window render target is a device context since Windows 8.
    let smooth = rt.cast::<ID2D1DeviceContext>().ok();
    let mut x = 0;
    while x < row.len() {
        let Some(first) = row.get(x).and_then(|c| c.picture) else {
            x += 1;
            continue;
        };
        let mut last = first;
        let mut end = x + 1;
        while let Some(next) = row.get(end).and_then(|c| c.picture)
            && last.continues_with(&next)
        {
            last = next;
            end += 1;
        }
        // A picture placed apart is drawn whole after the rows.
        if placed.iter().any(|p| p.key == first.key) {
            x = end;
            continue;
        }
        if let (Some(bitmap), Some(picture)) = (bitmaps.get(&first.key), grid.picture(first.key)) {
            let (l, t, _, _) = first.source(picture.width, picture.height);
            let (_, _, r, b) = last.source(picture.width, picture.height);
            let src = rect(l, t, r, b);
            let left = ox + x as f32 * cw;
            let dst = rect(left, top, ox + end as f32 * cw, top + ch);
            match &smooth {
                // High-quality cubic: a picture shrunk to its cells stays
                // sharp and smooth, where linear filtering skips pixels
                // and shimmers.
                // SAFETY: drawing call inside the caller's BeginDraw.
                Some(dc) => unsafe {
                    dc.DrawBitmap(
                        bitmap,
                        Some(&dst),
                        1.0,
                        D2D1_INTERPOLATION_MODE_HIGH_QUALITY_CUBIC,
                        Some(&src),
                        None,
                    );
                },
                // SAFETY: drawing call inside the caller's BeginDraw.
                None => unsafe {
                    rt.DrawBitmap(
                        bitmap,
                        Some(&dst),
                        1.0,
                        D2D1_BITMAP_INTERPOLATION_MODE_LINEAR,
                        Some(&src),
                    );
                },
            }
        }
        x = end;
    }
}

/// Draws the pictures placed apart from their cells (zoomed or selected)
/// over the repainted `rows`, each row band clipped on its own: a row not
/// repainted keeps what it shows, so nothing is drawn twice.
fn draw_placed(
    rt: &ID2D1RenderTarget,
    brush: &ID2D1SolidColorBrush,
    bitmaps: &HashMap<u32, ID2D1Bitmap>,
    pane: &PaneView<'_>,
    rows: impl Iterator<Item = usize>,
    (oy, ch): (f32, f32),
) {
    if pane.placed.is_empty() {
        return;
    }
    let smooth = rt.cast::<ID2D1DeviceContext>().ok();
    let (left, right) = (pane.rect.left as f32, pane.rect.right as f32);
    for y in rows {
        let top = oy + y as f32 * ch;
        for p in pane.placed {
            if p.bottom <= top || p.top >= top + ch {
                continue;
            }
            let band = rect(left, top, right, top + ch);
            let dst = rect(p.left, p.top, p.right, p.bottom);
            // SAFETY: drawing calls inside the caller's BeginDraw; the
            // clip is popped below.
            unsafe {
                rt.PushAxisAlignedClip(&band, D2D1_ANTIALIAS_MODE_ALIASED);
                if let Some(bitmap) = bitmaps.get(&p.key) {
                    match &smooth {
                        Some(dc) => dc.DrawBitmap(
                            bitmap,
                            Some(&dst),
                            1.0,
                            D2D1_INTERPOLATION_MODE_HIGH_QUALITY_CUBIC,
                            None,
                            None,
                        ),
                        None => rt.DrawBitmap(
                            bitmap,
                            Some(&dst),
                            1.0,
                            D2D1_BITMAP_INTERPOLATION_MODE_LINEAR,
                            None,
                        ),
                    }
                }
                if let Some(c) = p.outline {
                    // Two pixels wide, just outside the picture.
                    let ring = rect(p.left - 1.0, p.top - 1.0, p.right + 1.0, p.bottom + 1.0);
                    brush.SetColor(&color(c));
                    rt.DrawRectangle(&ring, brush, 2.0, None::<&ID2D1StrokeStyle>);
                }
                rt.PopAxisAlignedClip();
            }
        }
    }
}

fn draw_pane(
    rt: &ID2D1RenderTarget,
    brush: &ID2D1SolidColorBrush,
    atlas: &Atlas,
    pictures: &HashMap<u32, ID2D1Bitmap>,
    m: &CellMetrics,
    pane: &PaneView<'_>,
    (rows, force): (&[(usize, RowPlan)], bool),
) {
    let theme = pane.theme;
    let (cw, ch) = (m.width as f32, m.height as f32);
    let (ox, oy) = (pane.origin.0 as f32, pane.origin.1 as f32);
    let bounds = rect(
        pane.rect.left as f32,
        pane.rect.top as f32,
        pane.rect.right as f32,
        pane.rect.bottom as f32,
    );
    let fill = |r: &D2D_RECT_F, c: Rgb| {
        // SAFETY: drawing calls inside the caller's BeginDraw.
        unsafe {
            brush.SetColor(&color(c));
            rt.FillRectangle(r, brush);
        }
    };

    // SAFETY: drawing call inside the caller's BeginDraw; popped below.
    unsafe { rt.PushAxisAlignedClip(&bounds, D2D1_ANTIALIAS_MODE_ALIASED) };
    if pane.full || force {
        fill(&bounds, theme.background);
    }
    for (y, glyphs) in rows {
        let y = *y;
        let Some(row) = pane.grid.row(y) else {
            continue;
        };
        let top = oy + y as f32 * ch;
        let cursor = pane.cursor.filter(|c| c.y == y);
        let block_at = |x: usize, cell: &Cell| block_cursor_at(cursor, x, cell);
        let colours = |x: usize, cell: &Cell| cell_colours(theme, cursor, x, cell);

        // The row's full width, so that the side padding is repainted too.
        fill(
            &rect(bounds.left, top, bounds.right, top + ch),
            theme.background,
        );
        for (x, cell) in row.iter().enumerate() {
            let (_, bg) = colours(x, cell);
            if bg != theme.background {
                let left = ox + x as f32 * cw;
                fill(&rect(left, top, left + cw, top + ch), bg);
            }
        }
        draw_pictures(rt, pictures, pane.grid, row, (ox, top, cw, ch), pane.placed);
        // A picture covers its cells' backgrounds: a selection over it
        // shows as a tint, and a block cursor on it is drawn again.
        for (x, cell) in row.iter().enumerate() {
            if cell.picture.is_none() {
                continue;
            }
            let left = ox + x as f32 * cw;
            let r = rect(left, top, left + cw, top + ch);
            if block_at(x, cell) {
                fill(&r, theme.cursor);
            } else if cell.flags.contains(Flags::INVERSE) {
                // SAFETY: drawing calls inside the caller's BeginDraw.
                unsafe {
                    brush.SetColor(&color(theme.foreground));
                    brush.SetOpacity(0.35);
                    rt.FillRectangle(&r, brush);
                    brush.SetOpacity(1.0);
                }
            }
        }
        for (x, key) in glyphs {
            let (x, Some(cell)) = (*x, row.get(*x)) else {
                continue;
            };
            let left = ox + x as f32 * cw;
            let (fg, _) = colours(x, cell);
            if let Some(slot) = atlas.slots.get(key) {
                let src = slot_rect(slot);
                let dst = rect(left, top, left + slot.w as f32, top + slot.h as f32);
                // SAFETY: drawing call inside the caller's BeginDraw.
                unsafe {
                    brush.SetColor(&color(fg));
                    rt.FillOpacityMask(
                        &atlas.bitmap,
                        brush,
                        D2D1_OPACITY_MASK_CONTENT_TEXT_NATURAL,
                        Some(&dst),
                        Some(&src),
                    );
                }
            }
        }
        for (x, cell) in row.iter().enumerate() {
            let left = ox + x as f32 * cw;
            let (fg, _) = colours(x, cell);
            if cell.flags.contains(Flags::UNDERLINE) {
                let u = top + m.underline_top;
                fill(&rect(left, u, left + cw, u + m.underline_thickness), fg);
            }
            if cell.flags.contains(Flags::STRIKEOUT) {
                // Through the middle of lowercase letters.
                let s = top + (m.baseline * 0.7).round();
                fill(&rect(left, s, left + cw, s + m.underline_thickness), fg);
            }
        }
        if let Some(c) = cursor {
            let left = ox + c.x as f32 * cw;
            let bar = (m.underline_thickness * 2.0).max(2.0).round();
            match c.shape {
                CursorShape::Underline => {
                    fill(
                        &rect(left, top + ch - bar, left + cw, top + ch),
                        theme.cursor,
                    );
                }
                CursorShape::Beam => fill(&rect(left, top, left + bar, top + ch), theme.cursor),
                CursorShape::Block | CursorShape::Hollow => {}
            }
        }
        if let Some(c) = cursor.filter(|c| c.shape == CursorShape::Hollow) {
            let wide = row
                .get(c.x)
                .is_some_and(|cell| cell.flags.contains(Flags::WIDE));
            let left = ox + c.x as f32 * cw;
            let right = left + if wide { 2.0 * cw } else { cw };
            let outline = rect(left + 0.5, top + 0.5, right - 0.5, top + ch - 0.5);
            // SAFETY: drawing call inside the caller's BeginDraw.
            unsafe {
                brush.SetColor(&color(theme.cursor));
                rt.DrawRectangle(&outline, brush, 1.0, None::<&ID2D1StrokeStyle>);
            }
        }
    }
    draw_placed(
        rt,
        brush,
        pictures,
        pane,
        rows.iter().map(|(y, _)| *y),
        (oy, ch),
    );
    // See-through shapes, only over the rows just repainted.
    for o in pane.overlays {
        for (y, _) in rows {
            let top = oy + *y as f32 * ch;
            let (t, b) = (
                (o.rect.top as f32).max(top),
                (o.rect.bottom as f32).min(top + ch),
            );
            if t >= b {
                continue;
            }
            let r = rect(o.rect.left as f32, t, o.rect.right as f32, b);
            // SAFETY: drawing calls inside the caller's BeginDraw.
            unsafe {
                brush.SetColor(&color(o.colour));
                brush.SetOpacity(o.alpha.clamp(0.0, 1.0));
                rt.FillRectangle(&r, brush);
                brush.SetOpacity(1.0);
            }
        }
    }
    // SAFETY: matches the push above.
    unsafe { rt.PopAxisAlignedClip() };
}

fn rect(left: f32, top: f32, right: f32, bottom: f32) -> D2D_RECT_F {
    D2D_RECT_F {
        left,
        top,
        right,
        bottom,
    }
}

fn slot_rect(s: &Slot) -> D2D_RECT_F {
    rect(
        s.x as f32,
        s.y as f32,
        (s.x + s.w) as f32,
        (s.y + s.h) as f32,
    )
}

/// Whether the block cursor covers `cell` at `x` (either half of a wide
/// character). `cursor` is the cursor on this row, if any.
fn block_cursor_at(cursor: Option<Cursor>, x: usize, cell: &Cell) -> bool {
    cursor.is_some_and(|c| {
        c.shape == CursorShape::Block
            && (c.x == x || (c.x + 1 == x && cell.flags.contains(Flags::WIDE_SPACER)))
    })
}

/// A cell's text and background colours as drawn: with dim, inverse and
/// the block cursor applied.
fn cell_colours(theme: &Theme, cursor: Option<Cursor>, x: usize, cell: &Cell) -> (Rgb, Rgb) {
    if block_cursor_at(cursor, x, cell) {
        return (theme.cursor_text, theme.cursor);
    }
    let (mut fg, bg) = (theme.fg(cell.fg), theme.bg(cell.bg));
    if cell.flags.contains(Flags::DIM) {
        fg = blend(fg, bg);
    }
    if cell.flags.contains(Flags::INVERSE) {
        (bg, fg)
    } else {
        (fg, bg)
    }
}

/// Halfway between two colours, for dim text.
fn blend(a: Rgb, b: Rgb) -> Rgb {
    let mix = |x: u8, y: u8| ((u16::from(x) + u16::from(y)) / 2) as u8;
    Rgb::new(mix(a.r, b.r), mix(a.g, b.g), mix(a.b, b.b))
}

fn color(c: Rgb) -> D2D1_COLOR_F {
    D2D1_COLOR_F {
        r: f32::from(c.r) / 255.0,
        g: f32::from(c.g) / 255.0,
        b: f32::from(c.b) / 255.0,
        a: 1.0,
    }
}
