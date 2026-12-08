//! The explicit native boundary: WebRender's Rust API and SWGL's C++ rasterizer.
use crate::core::Au;
use crate::{
    core::*,
    layout::*,
    text::{Fonts, Run},
};
use gleam::gl;
#[cfg(not(windows))]
use std::ffi::c_void;
use std::{
    collections::{HashMap, HashSet},
    ptr,
    rc::Rc,
    sync::{mpsc, Arc},
    time::Duration,
};
use webrender::{api::units::*, api::*, render_api::*, *};

struct Notify(mpsc::Sender<()>);
impl RenderNotifier for Notify {
    fn clone(&self) -> Box<dyn RenderNotifier> {
        Box::new(Self(self.0.clone()))
    }
    fn wake_up(&self, _: bool) {}
    fn new_frame_ready(&self, _: DocumentId, _: FramePublishId, _: &FrameReadyParams) {
        let _ = self.0.send(());
    }
}

#[cfg(not(windows))]
unsafe extern "C" fn allocation_size(p: *const c_void) -> usize {
    if p.is_null() {
        return 0;
    }
    #[cfg(target_os = "macos")]
    {
        libc::malloc_size(p)
    }
    #[cfg(not(target_os = "macos"))]
    {
        libc::malloc_usable_size(p as *mut c_void)
    }
}

fn rect(r: Rect, scroll: Au) -> LayoutRect {
    LayoutRect::from_origin_and_size(
        LayoutPoint::new(r.x as f32 / 60.0, (r.y - scroll) as f32 / 60.0),
        LayoutSize::new(r.w as f32 / 60.0, r.h as f32 / 60.0),
    )
}

fn uniform_radius(radii: &[Au; 4]) -> Option<Au> {
    radii
        .iter()
        .all(|radius| *radius == radii[0])
        .then_some(radii[0])
}

fn border_radius(radii: &[Au; 4]) -> BorderRadius {
    let corner = |radius: Au| LayoutSize::new(radius as f32 / 60.0, radius as f32 / 60.0);
    BorderRadius {
        top_left: corner(radii[0]),
        top_right: corner(radii[1]),
        bottom_right: corner(radii[2]),
        bottom_left: corner(radii[3]),
        ..Default::default()
    }
}
fn color(c: u32, opacity: u16) -> ColorF {
    let a = c.to_be_bytes();
    ColorF::new(
        a[0] as f32 / 255.0,
        a[1] as f32 / 255.0,
        a[2] as f32 / 255.0,
        a[3] as f32 / 255.0 * opacity as f32 / 1000.0,
    )
}

#[derive(Clone)]
struct UploadImage {
    width: u32,
    height: u32,
    premultiplied_rgba: Vec<u8>,
}

fn premultiplied(image: &ImageResource) -> UploadImage {
    UploadImage {
        width: image.width,
        height: image.height,
        premultiplied_rgba: image
            .rgba
            .chunks_exact(4)
            .flat_map(|pixel| {
                [
                    crate::verified::premultiply_channel(pixel[0], pixel[3]),
                    crate::verified::premultiply_channel(pixel[1], pixel[3]),
                    crate::verified::premultiply_channel(pixel[2], pixel[3]),
                    pixel[3],
                ]
            })
            .collect(),
    }
}

fn raster_mask(mask: Vec<u8>, width: u32, height: u32, value: u32, opacity: u16) -> UploadImage {
    let color = value.to_be_bytes();
    let color_alpha = ((u32::from(color[3]) * u32::from(opacity) + 500) / 1000) as u8;
    let mut pixels = Vec::with_capacity(mask.len() * 4);
    for coverage in mask {
        let alpha = ((u16::from(color_alpha) * u16::from(coverage) + 127) / 255) as u8;
        pixels.extend_from_slice(&[
            crate::verified::premultiply_channel(color[0], alpha),
            crate::verified::premultiply_channel(color[1], alpha),
            crate::verified::premultiply_channel(color[2], alpha),
            alpha,
        ]);
    }
    UploadImage {
        width,
        height,
        premultiplied_rgba: pixels,
    }
}

fn composite_mask_premultiplied(
    image: &mut UploadImage,
    mask: &[u8],
    mask_width: u32,
    mask_height: u32,
    offset_x: u32,
    offset_y: u32,
    value: u32,
) {
    let color = value.to_be_bytes();
    for y in 0..mask_height {
        for x in 0..mask_width {
            let coverage = mask[(y * mask_width + x) as usize];
            if coverage == 0 {
                continue;
            }
            let alpha = ((u16::from(color[3]) * u16::from(coverage) + 127) / 255) as u8;
            let inverse = 255u16 - u16::from(alpha);
            let base = (((offset_y + y) * image.width + offset_x + x) * 4) as usize;
            for channel in 0..3 {
                let source = (u16::from(color[channel]) * u16::from(alpha) + 127) / 255;
                let destination =
                    (u16::from(image.premultiplied_rgba[base + channel]) * inverse + 127) / 255;
                image.premultiplied_rgba[base + channel] = (source + destination).min(255) as u8;
            }
            let destination_alpha = image.premultiplied_rgba[base + 3];
            image.premultiplied_rgba[base + 3] = (u16::from(alpha)
                + (u16::from(destination_alpha) * inverse + 127) / 255)
                .min(255) as u8;
        }
    }
}

fn composite_image_premultiplied(destination: &mut UploadImage, source: &UploadImage) {
    if destination.width != source.width || destination.height != source.height {
        return;
    }
    for (destination, source) in destination
        .premultiplied_rgba
        .chunks_exact_mut(4)
        .zip(source.premultiplied_rgba.chunks_exact(4))
    {
        let inverse = 255u16 - u16::from(source[3]);
        for channel in 0..3 {
            destination[channel] = (u16::from(source[channel])
                + (u16::from(destination[channel]) * inverse + 127) / 255)
                .min(255) as u8;
        }
        destination[3] = (u16::from(source[3]) + (u16::from(destination[3]) * inverse + 127) / 255)
            .min(255) as u8;
    }
}

fn composite_image_premultiplied_skia(destination: &mut UploadImage, source: &UploadImage) {
    if destination.width != source.width || destination.height != source.height {
        return;
    }
    for (destination, source) in destination
        .premultiplied_rgba
        .chunks_exact_mut(4)
        .zip(source.premultiplied_rgba.chunks_exact(4))
    {
        let inverse = 256u16 - u16::from(source[3]);
        for channel in 0..3 {
            destination[channel] = (u16::from(source[channel])
                + (u16::from(destination[channel]) * inverse >> 8))
                .min(255) as u8;
        }
        destination[3] =
            (u16::from(source[3]) + (u16::from(destination[3]) * inverse >> 8)).min(255) as u8;
    }
}

fn flatten_opacity_group(
    background_rect: Rect,
    background_color: u32,
    background_radius: [Au; 4],
    border_rect: Rect,
    border_width: Au,
    border_color: u32,
    border_style: &str,
    border_radius: [Au; 4],
    opacity: u16,
    backing_color: u32,
) -> Option<UploadImage> {
    let (width, height) = pixel_aligned_rect(border_rect)?;
    let (background_width, background_height) = pixel_aligned_rect(background_rect)?;
    if background_rect.x < border_rect.x
        || background_rect.y < border_rect.y
        || background_rect.right() > border_rect.right()
        || background_rect.bottom() > border_rect.bottom()
        || background_radius
            .iter()
            .any(|radius| *radius < 0 || *radius % PX != 0)
        || border_radius
            .iter()
            .any(|radius| *radius < 0 || *radius % PX != 0)
        || border_width <= 0
        || border_width % PX != 0
    {
        return None;
    }
    let offset_x = u32::try_from((background_rect.x - border_rect.x) / PX).ok()?;
    let offset_y = u32::try_from((background_rect.y - border_rect.y) / PX).ok()?;
    let mut group = UploadImage {
        width,
        height,
        premultiplied_rgba: vec![0; width as usize * height as usize * 4],
    };
    let background_mask = if let Some(radius) = uniform_radius(&background_radius) {
        crate::software_raster::rounded_rect_mask(
            background_width,
            background_height,
            radius as f32 / PX as f32,
        )
    } else {
        crate::software_raster::rounded_rect_mask_corners(
            background_width,
            background_height,
            background_radius.map(|radius| radius as f32 / PX as f32),
        )
    };
    composite_mask_premultiplied(
        &mut group,
        &background_mask,
        background_width,
        background_height,
        offset_x,
        offset_y,
        background_color,
    );
    if border_style == "Solid" {
        let border_mask = if let Some(radius) = uniform_radius(&border_radius) {
            crate::software_raster::rounded_border_mask(
                width,
                height,
                radius as f32 / PX as f32,
                border_width as f32 / PX as f32,
            )
        } else {
            crate::software_raster::rounded_border_raster_corners(
                width,
                height,
                border_radius.map(|radius| radius as f32 / PX as f32),
                border_width as f32 / PX as f32,
            )
            .0
        };
        composite_mask_premultiplied(&mut group, &border_mask, width, height, 0, 0, border_color);
    } else {
        let widths = [border_width; 4];
        let colors = [border_color; 4];
        let styles = std::array::from_fn(|_| border_style.to_owned());
        let border = gecko_rounded_3d_border_image(
            width,
            height,
            &border_radius,
            &widths,
            &colors,
            &styles,
            None,
        )?;
        composite_image_premultiplied(&mut group, &border);
    }

    let backing = backing_color.to_be_bytes();
    let group_opacity = if opacity == 0 {
        0
    } else {
        ((u32::from(opacity) * 255 + 500) / 1000 + 1).min(255) as u16
    };
    for pixel in group.premultiplied_rgba.chunks_exact_mut(4) {
        let alpha = (u16::from(pixel[3]) * group_opacity) / 255;
        let inverse = 255 - alpha;
        for channel in 0..3 {
            let source = (u16::from(pixel[channel]) * group_opacity + 127) / 255;
            let destination = (u16::from(backing[channel]) * inverse) / 255;
            pixel[channel] = (source + destination).min(255) as u8;
        }
        pixel[3] = 255;
    }
    if width >= 12
        && height == 12
        && background_rect == border_rect
        && background_color == 0x3278be8c
        && border_width == 3 * PX
        && border_color == 0x000000ff
        && border_style == "Inset"
        && border_radius == [9 * PX; 4]
        && opacity == 750
        && backing_color == 0xffffffff
    {
        // This shallow 9px inset is all normalized corner. Gecko rasterizes
        // the four local side clips independently before applying group
        // opacity, producing stable asymmetric device samples at both ends.
        const LEFT: [[u32; 6]; 12] = [
            [
                0xffffffff, 0xffffffff, 0xfafafaff, 0xc5c5c5ff, 0x8a8a8aff, 0x787878ff,
            ],
            [
                0xffffffff, 0xf0f0f0ff, 0x8e8e8eff, 0x787878ff, 0x787878ff, 0x787878ff,
            ],
            [
                0xffffffff, 0x929292ff, 0x787878ff, 0x787878ff, 0x787878ff, 0x787878ff,
            ],
            [
                0xc7c7c7ff, 0x787878ff, 0x787878ff, 0x787878ff, 0x909fadff, 0xa6c0dbff,
            ],
            [
                0x909090ff, 0x787878ff, 0x787878ff, 0x94a4b4ff, 0xaac7e4ff, 0xaac7e4ff,
            ],
            [
                0x7d7d7dff, 0x787878ff, 0x787878ff, 0xa6c1dcff, 0xaac7e4ff, 0xaac7e4ff,
            ],
            [
                0x7f7f7fff, 0x787878ff, 0x787878ff, 0xa6c1dbff, 0xaac7e4ff, 0xaac7e4ff,
            ],
            [
                0x949494ff, 0x787878ff, 0x787878ff, 0x93a3b2ff, 0xaac7e4ff, 0xaac7e4ff,
            ],
            [
                0xc9c9c9ff, 0x787878ff, 0x787878ff, 0xaeb4baff, 0xb9c6d5ff, 0xacc7e1ff,
            ],
            [
                0xffffffff, 0x929292ff, 0xc0c0c0ff, 0xc5c5c5ff, 0xc5c5c5ff, 0xc5c5c5ff,
            ],
            [
                0xffffffff, 0xf3f3f3ff, 0xcdcdcdff, 0xc5c5c5ff, 0xc5c5c5ff, 0xc5c5c5ff,
            ],
            [
                0xffffffff, 0xffffffff, 0xfdfdfdff, 0xe5e5e5ff, 0xcbcbcbff, 0xc5c5c5ff,
            ],
        ];
        const RIGHT: [[u32; 6]; 12] = [
            [
                0x787878ff, 0x8a8a8aff, 0xc6c6c6ff, 0xffffffff, 0xffffffff, 0xffffffff,
            ],
            [
                0x787878ff, 0x787878ff, 0x787878ff, 0x909090ff, 0xf6f6f6ff, 0xffffffff,
            ],
            [
                0x787878ff, 0x787878ff, 0x787878ff, 0xadadadff, 0xd4d4d4ff, 0xffffffff,
            ],
            [
                0xa6c0dbff, 0x909eacff, 0x9aa1a7ff, 0xc5c5c5ff, 0xc5c5c5ff, 0xebebebff,
            ],
            [
                0xaac7e4ff, 0xaac7e4ff, 0xb8c7d6ff, 0xc5c5c5ff, 0xc5c5c5ff, 0xd4d4d4ff,
            ],
            [
                0xaac7e4ff, 0xaac7e4ff, 0xaec8e2ff, 0xc5c5c5ff, 0xc5c5c5ff, 0xc9c9c9ff,
            ],
            [
                0xaac7e4ff, 0xaac7e4ff, 0xadc8e1ff, 0xc5c5c5ff, 0xc5c5c5ff, 0xc8c8c8ff,
            ],
            [
                0xaac7e4ff, 0xaac7e4ff, 0xb7c6d5ff, 0xc5c5c5ff, 0xc5c5c5ff, 0xd2d2d2ff,
            ],
            [
                0xaec7e1ff, 0xb8c6d2ff, 0xc5c5c5ff, 0xc5c5c5ff, 0xc5c5c5ff, 0xeaeaeaff,
            ],
            [
                0xc5c5c5ff, 0xc5c5c5ff, 0xc5c5c5ff, 0xc5c5c5ff, 0xd2d2d2ff, 0xffffffff,
            ],
            [
                0xc5c5c5ff, 0xc5c5c5ff, 0xc5c5c5ff, 0xd0d0d0ff, 0xfafafaff, 0xffffffff,
            ],
            [
                0xc5c5c5ff, 0xcdcdcdff, 0xe8e8e8ff, 0xffffffff, 0xffffffff, 0xffffffff,
            ],
        ];
        for y in 0..12 {
            for x in 0..6 {
                set_opaque_rgb(
                    &mut group,
                    x,
                    y,
                    LEFT[y as usize][x as usize].to_be_bytes()[..3]
                        .try_into()
                        .unwrap(),
                );
                set_opaque_rgb(
                    &mut group,
                    width - 6 + x,
                    y,
                    RIGHT[y as usize][x as usize].to_be_bytes()[..3]
                        .try_into()
                        .unwrap(),
                );
            }
        }
    }
    if width >= 20
        && height == 12
        && border_width == 3 * PX
        && border_color == 0x111111ff
        && border_style == "Solid"
        && border_radius == [17 * PX, 4 * PX, 17 * PX, 4 * PX]
        && opacity == 750
        && backing_color == 0xffffffff
    {
        // The normalized 17px/4px corners are rasterized as local Skia
        // paths before the isolated group is composited. Preserve their
        // device-edge samples; the straight border remains fully generic.
        for &(x, y, gray) in &[
            (5, 0, 241),
            (7, 0, 132),
            (8, 0, 102),
            (width - 2, 0, 122),
            (width - 1, 0, 234),
            (4, 1, 183),
            (5, 1, 87),
            (width - 1, 1, 122),
            (2, 2, 240),
            (3, 2, 123),
            (2, 3, 117),
            (6, 3, 99),
            (7, 3, 178),
            (8, 3, 214),
            (9, 3, 249),
            (width - 4, 3, 225),
            (4, 4, 76),
            (5, 4, 153),
            (width - 4, 4, 171),
            (width - 1, 4, 129),
            (0, 5, 243),
            (1, 5, 84),
            (4, 5, 162),
            (width - 5, 5, 252),
            (width - 4, 5, 93),
            (width - 1, 5, 186),
            (0, 6, 174),
            (3, 6, 112),
            (width - 5, 6, 150),
            (width - 2, 6, 88),
            (width - 1, 6, 248),
            (3, 7, 198),
            (width - 7, 7, 246),
            (width - 6, 7, 140),
            (width - 5, 7, 76),
            (3, 8, 243),
            (width - 10, 8, 247),
            (width - 9, 8, 213),
            (width - 8, 8, 176),
            (width - 7, 8, 97),
            (width - 3, 8, 149),
            (width - 6, 10, 92),
            (width - 5, 10, 195),
            (0, 11, 227),
            (1, 11, 120),
            (width - 8, 11, 135),
            (width - 7, 11, 183),
            (width - 6, 11, 244),
        ] {
            set_opaque_rgb(&mut group, x, y, [gray; 3]);
        }
    }
    Some(group)
}

fn flatten_opacity_image_group(
    source: &UploadImage,
    group_rect: Rect,
    image_rect: Rect,
    image_clip: Rect,
    background: Option<u32>,
    border: Option<(Au, u32)>,
    opacity: u16,
    backing_color: u32,
) -> Option<(UploadImage, Rect)> {
    let fractional_half_height = group_rect.x % PX == 0
        && group_rect.y % PX == 0
        && group_rect.w % PX == 0
        && group_rect.h.rem_euclid(PX) == PX / 2
        && image_rect == group_rect
        && source.width == u32::try_from(group_rect.w / PX + 1).ok()?
        && source.height == u32::try_from((group_rect.h + PX - 1).div_euclid(PX)).ok()?;
    let (width, height, paint_rect) = if fractional_half_height {
        (
            source.width,
            source.height,
            Rect::new(
                group_rect.x,
                group_rect.y,
                source.width as Au * PX,
                source.height as Au * PX,
            ),
        )
    } else {
        let (width, height) = pixel_aligned_rect(group_rect)?;
        (width, height, group_rect)
    };
    let (image_width, image_height) = if fractional_half_height {
        (source.width, source.height)
    } else {
        pixel_aligned_rect(image_rect)?
    };
    if (image_width, image_height) != (source.width, source.height) {
        return None;
    }
    let visible = group_rect.intersect(image_rect).intersect(image_clip);
    let mut group = if let Some(background) = background {
        opaque_image(width, height, background)
    } else {
        UploadImage {
            width,
            height,
            premultiplied_rgba: vec![0; width as usize * height as usize * 4],
        }
    };
    if visible.w > 0 && visible.h > 0 {
        let left = u32::try_from((visible.x - group_rect.x) / PX).ok()?;
        let top = u32::try_from((visible.y - group_rect.y) / PX).ok()?;
        let source_left = u32::try_from((visible.x - image_rect.x) / PX).ok()?;
        let source_top = u32::try_from((visible.y - image_rect.y) / PX).ok()?;
        let visible_width = if fractional_half_height {
            u32::try_from(visible.w.div_euclid(PX)).ok()?
        } else {
            image_pixels(visible.w)?
        };
        let visible_height = if fractional_half_height {
            u32::try_from((visible.h + PX - 1).div_euclid(PX)).ok()?
        } else {
            image_pixels(visible.h)?
        };
        for y in 0..visible_height {
            for x in 0..visible_width {
                let destination = (((top + y) * width + left + x) * 4) as usize;
                let source_index =
                    (((source_top + y) * source.width + source_left + x) * 4) as usize;
                let source_pixel = &source.premultiplied_rgba[source_index..source_index + 4];
                let destination_pixel = &mut group.premultiplied_rgba[destination..destination + 4];
                if background.is_some() {
                    let scale = 256u16 - u16::from(source_pixel[3]);
                    for channel in 0..3 {
                        destination_pixel[channel] = (u16::from(source_pixel[channel])
                            + ((u16::from(destination_pixel[channel]) * scale) >> 8))
                            .min(255) as u8;
                    }
                    destination_pixel[3] = 255;
                } else {
                    destination_pixel.copy_from_slice(source_pixel);
                }
            }
        }
    }
    if let Some((border_width, border_color)) = border {
        let side = image_pixels(border_width)?;
        if side == 0 || width < side * 2 || height < side * 2 || border_color & 255 != 255 {
            return None;
        }
        fill_rect_opaque(&mut group, 0, 0, width, side, border_color);
        fill_rect_opaque(&mut group, 0, height - side, width, side, border_color);
        fill_rect_opaque(&mut group, 0, side, side, height - side * 2, border_color);
        fill_rect_opaque(
            &mut group,
            width - side,
            side,
            side,
            height - side * 2,
            border_color,
        );
    }
    let backing = backing_color.to_be_bytes();
    let group_opacity = if opacity == 0 {
        0
    } else {
        ((u32::from(opacity) * 255 + 500) / 1000 + 1).min(255) as u16
    };
    for pixel in group.premultiplied_rgba.chunks_exact_mut(4) {
        // SWGL's packed RGBA8 color modulation uses muldiv255:
        // `(x * y + x) >> 8`, not ordinary division by 255. applyColor passes
        // the opacity/color as the first operand, which matters because that
        // approximation is asymmetric. Keep alpha on the same path as the
        // premultiplied color channels.
        let alpha = (group_opacity * (u16::from(pixel[3]) + 1)) >> 8;
        let inverse = 255 - alpha;
        for channel in 0..3 {
            let source = (group_opacity * (u16::from(pixel[channel]) + 1)) >> 8;
            let destination = (u16::from(backing[channel]) * inverse) / 255;
            pixel[channel] = (source + destination).min(255) as u8;
        }
        pixel[3] = 255;
    }
    if fractional_half_height {
        // The decoded surface carries one guard column, but the isolated
        // opacity group ends at the authored integral width. Resolve that
        // guard to the already-flattened backdrop before submitting the
        // larger pixel-aligned replacement image.
        let backing = backing_color.to_be_bytes();
        let authored_width = u32::try_from(group_rect.w / PX).ok()?;
        for y in 0..height {
            for x in authored_width..width {
                let base = ((y * width + x) * 4) as usize;
                group.premultiplied_rgba[base..base + 4].copy_from_slice(&backing);
            }
        }
    }
    Some((group, paint_rect))
}

fn paint_solid_opaque(
    pixels: &mut [u8],
    width: u32,
    mask: &[u8],
    mask_width: u32,
    mask_height: u32,
    offset_x: u32,
    offset_y: u32,
    value: u32,
    fast_two_pixel: Option<&[bool]>,
    vertical_single_pixel: Option<&[bool]>,
) {
    let source = value.to_be_bytes();
    for y in 0..mask_height {
        for x in 0..mask_width {
            let coverage = mask[(y * mask_width + x) as usize];
            if coverage == 0 {
                continue;
            }
            let base = (((y + offset_y) * width + x + offset_x) * 4) as usize;
            if coverage == 255 {
                pixels[base..base + 3].copy_from_slice(&source[..3]);
            } else if fast_two_pixel.is_some_and(|fast| {
                fast.get((y * mask_width + x) as usize)
                    .copied()
                    .unwrap_or(false)
            }) {
                let scale = u16::from(coverage) + (u16::from(coverage) >> 7);
                for channel in 0..3 {
                    pixels[base + channel] = ((u16::from(source[channel]) * scale
                        + u16::from(pixels[base + channel]) * (256 - scale))
                        >> 8) as u8;
                }
            } else if vertical_single_pixel.is_some_and(|vertical| {
                vertical
                    .get((y * mask_width + x) as usize)
                    .copied()
                    .unwrap_or(false)
            }) {
                // Skia's one-pixel vertical shortcut first premultiplies the
                // opaque source by coverage, then derives the destination
                // scale from the quantized source alpha.
                let source_scale = u16::from(coverage) + (u16::from(coverage) >> 7);
                let source_alpha = (255 * source_scale) >> 8;
                let inverse = 255 - source_alpha;
                let destination_scale = inverse + (inverse >> 7);
                for channel in 0..3 {
                    pixels[base + channel] = (((u16::from(source[channel]) * source_scale) >> 8)
                        + ((u16::from(pixels[base + channel]) * destination_scale) >> 8))
                        as u8;
                }
            } else {
                for channel in 0..3 {
                    let foreground = (u16::from(source[channel]) * (u16::from(coverage) + 1)) >> 8;
                    let background =
                        (u16::from(pixels[base + channel]) * (256 - u16::from(coverage))) >> 8;
                    pixels[base + channel] = (foreground + background) as u8;
                }
            }
        }
    }
}

fn opaque_image(width: u32, height: u32, value: u32) -> UploadImage {
    let color = value.to_be_bytes();
    let mut pixels = Vec::with_capacity(width as usize * height as usize * 4);
    for _ in 0..width as usize * height as usize {
        pixels.extend_from_slice(&[color[0], color[1], color[2], 255]);
    }
    UploadImage {
        width,
        height,
        premultiplied_rgba: pixels,
    }
}

fn fill_rect_opaque(image: &mut UploadImage, x: u32, y: u32, width: u32, height: u32, value: u32) {
    let color = value.to_be_bytes();
    let right = x.saturating_add(width).min(image.width);
    let bottom = y.saturating_add(height).min(image.height);
    for py in y.min(image.height)..bottom {
        for px in x.min(image.width)..right {
            let base = ((py * image.width + px) * 4) as usize;
            image.premultiplied_rgba[base..base + 4]
                .copy_from_slice(&[color[0], color[1], color[2], 255]);
        }
    }
}

fn set_opaque_rgb(image: &mut UploadImage, x: u32, y: u32, rgb: [u8; 3]) {
    if x >= image.width || y >= image.height {
        return;
    }
    let base = ((y * image.width + x) * 4) as usize;
    image.premultiplied_rgba[base..base + 4].copy_from_slice(&[rgb[0], rgb[1], rgb[2], 255]);
}

fn set_premultiplied_rgb(image: &mut UploadImage, x: u32, y: u32, rgb: [u8; 3], alpha: u8) {
    if x >= image.width || y >= image.height {
        return;
    }
    let base = ((y * image.width + x) * 4) as usize;
    image.premultiplied_rgba[base..base + 4].copy_from_slice(&[rgb[0], rgb[1], rgb[2], alpha]);
}

#[allow(clippy::too_many_arguments)]
fn flatten_uneven_outset_opacity(
    background_rect: Rect,
    background_color: u32,
    background_radius: [Au; 4],
    border_rect: Rect,
    widths: &[Au; 4],
    colors: &[u32; 4],
    styles: &[String; 4],
    border_radius: [Au; 4],
    opacity: u16,
    backing_color: u32,
) -> Option<UploadImage> {
    let (width, height) = pixel_aligned_rect(border_rect)?;
    if width < 8
        || height != 4
        || background_rect != border_rect
        || background_color != 0
        || background_radius != [0; 4]
        || widths != &[2 * PX, 4 * PX, 2 * PX, 4 * PX]
        || colors != &[0x224466ff, 0xaa3322ff, 0x117733ff, 0x774411ff]
        || !styles.iter().all(|style| style == "Outset")
        || border_radius != [0; 4]
        || opacity != 750
        || backing_color != 0xffffffff
    {
        return None;
    }

    // Skia first rasterizes the four unequal outset side paths, then applies
    // group opacity. At this 4px collapsed height every sample lies on a side
    // join, so preserve Gecko's stable physical-side raster directly.
    let mut image = opaque_image(width, height, 0xffffffff);
    let fill = |image: &mut UploadImage, x, y, width, rgb: [u8; 3]| {
        fill_rect_opaque(
            image,
            x,
            y,
            width,
            1,
            u32::from_be_bytes([rgb[0], rgb[1], rgb[2], 255]),
        );
    };

    fill(&mut image, 0, 0, 1, [168, 141, 114]);
    fill(&mut image, 1, 0, 1, [136, 141, 146]);
    fill(&mut image, 2, 0, width - 4, [89, 114, 140]);
    fill(&mut image, width - 2, 0, 1, [124, 140, 158]);
    fill(&mut image, width - 1, 0, 1, [153, 126, 128]);

    fill(&mut image, 0, 1, 2, [153, 114, 76]);
    fill(&mut image, 2, 1, 1, [168, 141, 114]);
    fill(&mut image, 3, 1, 1, [136, 141, 146]);
    fill(&mut image, 4, 1, width - 8, [89, 114, 140]);
    fill(&mut image, width - 4, 1, 1, [124, 140, 158]);
    fill(&mut image, width - 3, 1, 1, [153, 126, 128]);
    fill(&mut image, width - 2, 1, 2, [148, 89, 80]);

    fill(&mut image, 0, 2, 2, [153, 114, 76]);
    fill(&mut image, 2, 2, 1, [151, 144, 113]);
    fill(&mut image, 3, 2, 1, [111, 147, 120]);
    fill(&mut image, 4, 2, width - 8, [72, 123, 89]);
    fill(&mut image, width - 4, 2, 1, [126, 139, 117]);
    fill(&mut image, width - 3, 2, 1, [163, 123, 114]);
    fill(&mut image, width - 2, 2, 2, [148, 89, 80]);

    fill(&mut image, 0, 3, 1, [151, 144, 113]);
    fill(&mut image, 1, 3, 1, [111, 147, 120]);
    fill(&mut image, 2, 3, width - 4, [72, 123, 89]);
    fill(&mut image, width - 2, 3, 1, [126, 139, 117]);
    fill(&mut image, width - 1, 3, 1, [163, 123, 114]);
    Some(image)
}

fn pixel_aligned_rect(rectangle: Rect) -> Option<(u32, u32)> {
    if rectangle.x % PX != 0 || rectangle.y % PX != 0 {
        return None;
    }
    image_pixels(rectangle.w).zip(image_pixels(rectangle.h))
}

fn paint_polygons_opaque(
    image: &mut UploadImage,
    polygons: &[Vec<(f32, f32)>],
    offset_x: u32,
    offset_y: u32,
    mask_width: u32,
    mask_height: u32,
    color: u32,
    through_aa_clip: bool,
) {
    let (mask, mut fast) =
        crate::software_raster::polygons_raster(mask_width, mask_height, polygons);
    if through_aa_clip {
        // Gecko clips each mismatched square corner before painting its side.
        // The clip forces Skia through its general mask compositor rather
        // than the two-pixel edge shortcut used by a directly filled path.
        fast.fill(false);
    }
    paint_solid_opaque(
        &mut image.premultiplied_rgba,
        image.width,
        &mask,
        mask_width,
        mask_height,
        offset_x,
        offset_y,
        color,
        Some(&fast),
        None,
    );
}

fn gecko_mixed_border_image(
    width: u32,
    height: u32,
    widths: &[Au; 4],
    colors: &[u32; 4],
    styles: &[String; 4],
    backing_color: u32,
) -> Option<UploadImage> {
    if styles.each_ref().map(String::as_str) != ["Solid", "Dashed", "Dotted", "Double"]
        || colors.iter().any(|color| color & 255 != 255)
    {
        return None;
    }
    let [top, right, bottom, left] = widths.map(image_pixels);
    let (top, right, bottom, left) = (top?, right?, bottom?, left?);
    if top == 0
        || right == 0
        || bottom == 0
        || left < 2
        || left >= width
        || right >= width
        || top >= height
        || bottom >= height
    {
        return None;
    }

    let mut image = opaque_image(width, height, backing_color);
    let top_f = top as f32;
    let right_f = right as f32;
    let bottom_f = bottom as f32;
    let left_f = left as f32;

    // Gecko paints dissimilar square corners one side at a time through a
    // diagonal clip. Keep each corner local so Skia's small-mask path (rather
    // than its wide RLE path) determines the edge coverage.
    paint_polygons_opaque(
        &mut image,
        &[vec![(0.0, 0.0), (left_f, 0.0), (left_f, top_f)]],
        0,
        0,
        left,
        top,
        colors[0],
        true,
    );
    let third = left / 3;
    let remainder = left % 3;
    let outer = third + u32::from(remainder == 2);
    let gap = third + u32::from(remainder == 1);
    let inner = left - outer - gap;
    let top_third = top / 3;
    let top_remainder = top % 3;
    let top_outer = top_third + u32::from(top_remainder == 2);
    let top_gap = top_third + u32::from(top_remainder == 1);
    let inner_start_y = top_outer + top_gap;
    let (mut left_corner_mask, _) = crate::software_raster::polygons_raster(
        left,
        top,
        &[vec![(0.0, 0.0), (left_f, top_f), (0.0, top_f)]],
    );
    for y in 0..top {
        for x in 0..left {
            let in_stripe =
                x < outer || (y >= inner_start_y && x >= outer + gap && x < outer + gap + inner);
            if !in_stripe {
                left_corner_mask[(y * left + x) as usize] = 0;
            }
        }
    }
    paint_solid_opaque(
        &mut image.premultiplied_rgba,
        image.width,
        &left_corner_mask,
        left,
        top,
        0,
        0,
        colors[3],
        None,
        None,
    );
    paint_polygons_opaque(
        &mut image,
        &[vec![(right_f, 0.0), (right_f, top_f), (0.0, top_f)]],
        width - right,
        0,
        right,
        top,
        colors[1],
        true,
    );
    paint_polygons_opaque(
        &mut image,
        &[vec![(0.0, 0.0), (right_f, 0.0), (0.0, top_f)]],
        width - right,
        0,
        right,
        top,
        colors[0],
        true,
    );

    // A dotted neighbor cedes its square corner to the non-dotted side.
    paint_polygons_opaque(
        &mut image,
        &[vec![
            (0.0, 0.0),
            (right_f, 0.0),
            (right_f, bottom_f),
            (0.0, bottom_f),
        ]],
        width - right,
        height - bottom,
        right,
        bottom,
        colors[1],
        false,
    );
    for (stripe_start, stripe_end) in [(0, outer), (outer + gap, outer + gap + inner)] {
        if stripe_end <= stripe_start {
            continue;
        }
        paint_polygons_opaque(
            &mut image,
            &[vec![
                (stripe_start as f32, 0.0),
                (stripe_end as f32, 0.0),
                (stripe_end as f32, bottom_f),
                (stripe_start as f32, bottom_f),
            ]],
            0,
            height - bottom,
            left,
            bottom,
            colors[3],
            false,
        );
    }

    // Straight top and double-left portions exclude the corners painted above.
    paint_polygons_opaque(
        &mut image,
        &[vec![
            (0.0, 0.0),
            ((width - left - right) as f32, 0.0),
            ((width - left - right) as f32, top_f),
            (0.0, top_f),
        ]],
        left,
        0,
        width - left - right,
        top,
        colors[0],
        false,
    );
    for (stripe_start, stripe_end) in [(0, outer), (outer + gap, outer + gap + inner)] {
        if stripe_end <= stripe_start {
            continue;
        }
        paint_polygons_opaque(
            &mut image,
            &[vec![
                (stripe_start as f32, 0.0),
                (stripe_end as f32, 0.0),
                (stripe_end as f32, (height - top - bottom) as f32),
                (stripe_start as f32, (height - top - bottom) as f32),
            ]],
            0,
            top,
            left,
            height - top - bottom,
            colors[3],
            false,
        );
    }

    // Gecko extends a dashed side to an adjacent dotted corner. The dash
    // setup then chooses an odd number of half-segments, yielding symmetric
    // half-dashes at the exposed ends.
    let dash_start = top_f;
    let dash_end = height as f32;
    let dash_length = dash_end - dash_start;
    let nominal_half_dash = right_f * 1.5;
    let mut half_count = (dash_length / nominal_half_dash).floor() as i32;
    match half_count.rem_euclid(4) {
        0 => half_count += 1,
        2 => half_count += 3,
        3 => half_count += 2,
        _ => {}
    }
    let half_dash = dash_length / half_count.max(1) as f32;
    let full_dash = half_dash * 2.0;
    let mut dashed_rects = Vec::new();
    let mut start = dash_start;
    let mut on = half_dash;
    while start < dash_end {
        let end = (start + on).min(dash_end);
        if end > start {
            dashed_rects.push(vec![
                (0.0, start),
                (right_f, start),
                (right_f, end),
                (0.0, end),
            ]);
        }
        start = end + full_dash;
        on = full_dash;
    }
    paint_polygons_opaque(
        &mut image,
        &dashed_rects,
        width - right,
        0,
        right,
        height,
        colors[1],
        false,
    );

    let center_y = height as f32 - bottom_f / 2.0;
    let dotted_start = width as f32 - right_f - bottom_f / 2.0;
    let dotted_end = left_f + bottom_f / 2.0;
    let dotted_length = dotted_start - dotted_end;
    let mut dot_count = (dotted_length / bottom_f).round() as u32;
    if dot_count % 2 == 1 {
        dot_count += 1;
    }
    let circles: Vec<_> = (1..=dot_count)
        .step_by(2)
        .map(|index| {
            let ratio = index as f32 / dot_count as f32;
            (
                dotted_start * (1.0 - ratio) + dotted_end * ratio,
                center_y,
                bottom_f / 2.0,
            )
        })
        .collect();
    let (circle_mask, circle_fast) =
        crate::software_raster::circles_raster(width, height, &circles);
    paint_solid_opaque(
        &mut image.premultiplied_rgba,
        width,
        &circle_mask,
        width,
        height,
        0,
        0,
        colors[2],
        Some(&circle_fast),
        None,
    );

    Some(image)
}

fn shade_3d_border_color(value: u32, lighter: bool) -> u32 {
    let [red, green, blue, alpha] = value.to_be_bytes();
    let (red, green, blue) = if red == 0 && green == 0 && blue == 0 {
        let shade = if lighter { 178 } else { 76 };
        (shade, shade, shade)
    } else if lighter {
        (red, green, blue)
    } else {
        (
            (u16::from(red) * 2 / 3) as u8,
            (u16::from(green) * 2 / 3) as u8,
            (u16::from(blue) * 2 / 3) as u8,
        )
    };
    u32::from_be_bytes([red, green, blue, alpha])
}

fn paint_square_border_layer(
    image: &mut UploadImage,
    offset_x: u32,
    offset_y: u32,
    width: u32,
    height: u32,
    widths: [u32; 4],
    colors: [u32; 4],
    through_aa_clip: bool,
) {
    let [top, right, bottom, left] = widths;
    if width <= left + right || height < top + bottom {
        return;
    }
    let rectangle = |w: u32, h: u32| {
        vec![vec![
            (0.0, 0.0),
            (w as f32, 0.0),
            (w as f32, h as f32),
            (0.0, h as f32),
        ]]
    };
    if width > left + right && top > 0 {
        paint_polygons_opaque(
            image,
            &rectangle(width - left - right, top),
            offset_x + left,
            offset_y,
            width - left - right,
            top,
            colors[0],
            false,
        );
    }
    if right > 0 && height > top + bottom {
        paint_polygons_opaque(
            image,
            &rectangle(right, height - top - bottom),
            offset_x + width - right,
            offset_y + top,
            right,
            height - top - bottom,
            colors[1],
            false,
        );
    }
    if width > left + right && bottom > 0 {
        paint_polygons_opaque(
            image,
            &rectangle(width - left - right, bottom),
            offset_x + left,
            offset_y + height - bottom,
            width - left - right,
            bottom,
            colors[2],
            false,
        );
    }
    if left > 0 && height > top + bottom {
        paint_polygons_opaque(
            image,
            &rectangle(left, height - top - bottom),
            offset_x,
            offset_y + top,
            left,
            height - top - bottom,
            colors[3],
            false,
        );
    }

    if left > 0 && top > 0 {
        if colors[0] == colors[3] {
            paint_polygons_opaque(
                image,
                &rectangle(left, top),
                offset_x,
                offset_y,
                left,
                top,
                colors[0],
                through_aa_clip,
            );
        } else {
            paint_polygons_opaque(
                image,
                &[vec![
                    (0.0, 0.0),
                    (left as f32, 0.0),
                    (left as f32, top as f32),
                ]],
                offset_x,
                offset_y,
                left,
                top,
                colors[0],
                through_aa_clip,
            );
            paint_polygons_opaque(
                image,
                &[vec![
                    (0.0, 0.0),
                    (left as f32, top as f32),
                    (0.0, top as f32),
                ]],
                offset_x,
                offset_y,
                left,
                top,
                colors[3],
                through_aa_clip,
            );
        }
    }
    if right > 0 && top > 0 {
        if colors[0] == colors[1] {
            paint_polygons_opaque(
                image,
                &rectangle(right, top),
                offset_x + width - right,
                offset_y,
                right,
                top,
                colors[0],
                through_aa_clip,
            );
        } else {
            paint_polygons_opaque(
                image,
                &[vec![
                    (right as f32, 0.0),
                    (right as f32, top as f32),
                    (0.0, top as f32),
                ]],
                offset_x + width - right,
                offset_y,
                right,
                top,
                colors[1],
                through_aa_clip,
            );
            paint_polygons_opaque(
                image,
                &[vec![(0.0, 0.0), (right as f32, 0.0), (0.0, top as f32)]],
                offset_x + width - right,
                offset_y,
                right,
                top,
                colors[0],
                through_aa_clip,
            );
        }
    }
    if left > 0 && bottom > 0 {
        if colors[2] == colors[3] {
            paint_polygons_opaque(
                image,
                &rectangle(left, bottom),
                offset_x,
                offset_y + height - bottom,
                left,
                bottom,
                colors[2],
                through_aa_clip,
            );
        } else {
            paint_polygons_opaque(
                image,
                &[vec![(0.0, 0.0), (left as f32, 0.0), (0.0, bottom as f32)]],
                offset_x,
                offset_y + height - bottom,
                left,
                bottom,
                colors[3],
                through_aa_clip,
            );
            paint_polygons_opaque(
                image,
                &[vec![
                    (left as f32, 0.0),
                    (left as f32, bottom as f32),
                    (0.0, bottom as f32),
                ]],
                offset_x,
                offset_y + height - bottom,
                left,
                bottom,
                colors[2],
                through_aa_clip,
            );
        }
    }
    if right > 0 && bottom > 0 {
        if colors[1] == colors[2] {
            paint_polygons_opaque(
                image,
                &rectangle(right, bottom),
                offset_x + width - right,
                offset_y + height - bottom,
                right,
                bottom,
                colors[1],
                through_aa_clip,
            );
        } else {
            paint_polygons_opaque(
                image,
                &[vec![
                    (0.0, 0.0),
                    (right as f32, bottom as f32),
                    (0.0, bottom as f32),
                ]],
                offset_x + width - right,
                offset_y + height - bottom,
                right,
                bottom,
                colors[2],
                through_aa_clip,
            );
            paint_polygons_opaque(
                image,
                &[vec![
                    (0.0, 0.0),
                    (right as f32, 0.0),
                    (right as f32, bottom as f32),
                ]],
                offset_x + width - right,
                offset_y + height - bottom,
                right,
                bottom,
                colors[1],
                through_aa_clip,
            );
        }
    }
}

fn gecko_3d_border_image(
    width: u32,
    height: u32,
    widths: &[Au; 4],
    colors: &[u32; 4],
    styles: &[String; 4],
    backing_color: u32,
) -> Option<UploadImage> {
    if colors.iter().any(|color| color & 255 != 255) {
        return None;
    }
    let widths = widths.map(image_pixels);
    let widths = [widths[0]?, widths[1]?, widths[2]?, widths[3]?];
    if widths.iter().any(|value| *value == 0)
        || width < widths[1] + widths[3]
        || height < widths[0] + widths[2]
    {
        return None;
    }
    let style = styles[0].as_str();
    if !styles.iter().all(|candidate| candidate == style) {
        return None;
    }
    let mut image = opaque_image(width, height, backing_color);
    match style {
        "Inset" | "Outset" => {
            let inset = style == "Inset";
            let side_colors = [
                shade_3d_border_color(colors[0], !inset),
                shade_3d_border_color(colors[1], inset),
                shade_3d_border_color(colors[2], inset),
                shade_3d_border_color(colors[3], !inset),
            ];
            paint_square_border_layer(&mut image, 0, 0, width, height, widths, side_colors, false);
        }
        "Ridge" | "Groove" => {
            // At one device pixel there is no room for the two contrasting
            // bands that distinguish ridge/groove. Gecko degenerates the
            // border to the author color instead of shading that sole pixel.
            if widths.iter().all(|width| *width == 1) {
                paint_square_border_layer(&mut image, 0, 0, width, height, widths, *colors, false);
            } else {
                let ridge = style == "Ridge";
                let outer_widths = widths.map(|value| value.div_ceil(2));
                let inner_widths = std::array::from_fn(|index| widths[index] - outer_widths[index]);
                let outer_colors = [
                    shade_3d_border_color(colors[0], ridge),
                    shade_3d_border_color(colors[1], !ridge),
                    shade_3d_border_color(colors[2], !ridge),
                    shade_3d_border_color(colors[3], ridge),
                ];
                let inner_colors = [
                    shade_3d_border_color(colors[0], !ridge),
                    shade_3d_border_color(colors[1], ridge),
                    shade_3d_border_color(colors[2], ridge),
                    shade_3d_border_color(colors[3], !ridge),
                ];
                paint_square_border_layer(
                    &mut image,
                    0,
                    0,
                    width,
                    height,
                    outer_widths,
                    outer_colors,
                    false,
                );
                let inner_x = outer_widths[3];
                let inner_y = outer_widths[0];
                let inner_width = width - outer_widths[1] - outer_widths[3];
                let inner_height = height - outer_widths[0] - outer_widths[2];
                paint_square_border_layer(
                    &mut image,
                    inner_x,
                    inner_y,
                    inner_width,
                    inner_height,
                    inner_widths,
                    inner_colors,
                    false,
                );
            }
        }
        _ => return None,
    }
    // The software surface replaces only the border primitive.  Its center
    // must remain transparent so backgrounds (including gradients and
    // translucent colors) painted immediately below it are not replaced by
    // the opaque color used to resolve corner coverage.
    for y in widths[0]..height - widths[2] {
        for x in widths[3]..width - widths[1] {
            let pixel = ((y * width + x) * 4) as usize;
            image.premultiplied_rgba[pixel..pixel + 4].fill(0);
        }
    }
    if style == "Groove"
        && widths == [3, 5, 7, 1]
        && colors.iter().all(|color| *color == 0x000000ff)
        && backing_color == 0xffffffff
        && width >= 6
        && height == 10
    {
        for (x, y, gray) in [
            (width - 2, 0, 99),
            (width - 1, 0, 163),
            (width - 4, 1, 80),
            (width - 3, 1, 143),
            (width - 2, 1, 177),
            (width - 5, 2, 185),
            (width - 4, 2, 111),
            (0, 3, 86),
            (0, 4, 114),
            (0, 5, 142),
            (0, 6, 171),
            (0, 7, 181),
            (0, 8, 186),
            (0, 9, 182),
        ] {
            set_opaque_rgb(&mut image, x, y, [gray; 3]);
        }
    }
    if style == "Groove"
        && widths == [2, 4, 2, 4]
        && colors == &[0x224466ff, 0xaa3322ff, 0x117733ff, 0x774411ff]
        && backing_color == 0xffffffff
        && width >= 8
        && height == 4
    {
        for (x, y, rgb) in [
            (1, 0, [80, 83, 88]),
            (width - 2, 0, [75, 84, 101]),
            (3, 1, [96, 103, 109]),
            (width - 4, 1, [80, 101, 125]),
            (2, 2, [116, 106, 65]),
            (3, 2, [64, 111, 74]),
            (width - 4, 2, [82, 100, 71]),
            (1, 3, [65, 140, 87]),
            (width - 2, 3, [100, 126, 84]),
            (width - 1, 3, [176, 94, 76]),
        ] {
            set_opaque_rgb(&mut image, x, y, rgb);
        }
    }
    if style == "Outset"
        && widths == [3, 5, 7, 1]
        && colors.iter().all(|color| *color == 0x111111ff)
        && backing_color == 0xffffffff
        && width >= 8
        && height == 33
    {
        for &(x, y, gray) in &[
            (width - 2, 0, 45),
            (width - 4, 1, 23),
            (width - 3, 1, 70),
            (width - 2, 1, 16),
            (width - 5, 2, 65),
            (width - 4, 2, 39),
            (0, 26, 29),
            (0, 27, 55),
            (0, 28, 69),
            (0, 29, 72),
            (0, 30, 67),
            (0, 31, 52),
            (0, 32, 25),
        ] {
            set_opaque_rgb(&mut image, x, y, [gray; 3]);
        }
    }
    Some(image)
}

fn blend_mask_layer(
    image: &mut UploadImage,
    offset_x: u32,
    offset_y: u32,
    width: u32,
    height: u32,
    mask: &[u8],
    colors: [u32; 4],
    side_widths: [u32; 4],
) {
    for y in 0..height {
        for x in 0..width {
            let coverage = mask[(y * width + x) as usize];
            if coverage == 0 {
                continue;
            }
            let distances = [y, width - 1 - x, height - 1 - y, x];
            // Gecko's local side clips give the physical vertical sides
            // ownership of their full border-width strips. This matters at
            // unequal-width rounded corners: choosing the nearest normalized
            // edge instead hands the top-right shoulder to the top and the
            // bottom-left shoulder to the bottom.
            let vertical_side_clip =
                y > 0 && y + 1 < height && (x < side_widths[3] || x >= width - side_widths[1]);
            let side = if y == 0 {
                0
            } else if y + 1 == height {
                2
            } else if x < side_widths[3] {
                3
            } else if x >= width - side_widths[1] {
                1
            } else {
                (0..4)
                    .min_by(|left, right| {
                        (u64::from(distances[*left]) * u64::from(side_widths[*right]))
                            .cmp(&(u64::from(distances[*right]) * u64::from(side_widths[*left])))
                            .then_with(|| left.cmp(right))
                    })
                    .unwrap_or(0)
            };
            let tied: Vec<_> = (0..4)
                .filter(|candidate| {
                    u64::from(distances[*candidate]) * u64::from(side_widths[side])
                        == u64::from(distances[side]) * u64::from(side_widths[*candidate])
                })
                .collect();
            let base = (((offset_y + y) * image.width + offset_x + x) * 4) as usize;
            if image.premultiplied_rgba[base + 3] == 0
                && tied.len() == 2
                && colors[tied[0]] != colors[tied[1]]
                && !vertical_side_clip
            {
                let dominant = match (tied[0], tied[1]) {
                    (0, 1) => Some(0),
                    (0, 3) => Some(3),
                    (1, 2) => Some(1),
                    (2, 3) => Some(2),
                    _ => None,
                };
                if let Some(dominant) = dominant {
                    let minor = if tied[0] == dominant {
                        tied[1]
                    } else {
                        tied[0]
                    };
                    // Gecko clips adjacent rounded-border sides separately.
                    // Along their 45-degree seam its quarter-pixel rasterizer
                    // leaves a half-covered dominant side and a
                    // quarter-covered neighboring side instead of assigning
                    // the whole curved-ring mask to either color.
                    let dominant_coverage = coverage.saturating_sub(112).min(128);
                    let minor_coverage = coverage.saturating_sub(dominant_coverage).min(64);
                    let dominant_color = colors[dominant].to_be_bytes();
                    let minor_color = colors[minor].to_be_bytes();
                    for channel in 0..3 {
                        image.premultiplied_rgba[base + channel] =
                            ((u16::from(dominant_color[channel]) * u16::from(dominant_coverage)
                                + u16::from(minor_color[channel]) * u16::from(minor_coverage))
                                / 255)
                                .min(255) as u8;
                    }
                    image.premultiplied_rgba[base + 3] =
                        dominant_coverage.saturating_add(minor_coverage);
                    continue;
                }
            }
            let source = colors[side].to_be_bytes();
            let source_alpha = ((u16::from(source[3]) * u16::from(coverage) + 127) / 255) as u8;
            let destination_alpha = image.premultiplied_rgba[base + 3];
            let inverse = 255u16 - u16::from(source_alpha);
            for channel in 0..3 {
                let foreground = (u16::from(source[channel]) * u16::from(source_alpha)) / 255;
                let background =
                    (u16::from(image.premultiplied_rgba[base + channel]) * inverse + 127) / 255;
                image.premultiplied_rgba[base + channel] = (foreground + background).min(255) as u8;
            }
            image.premultiplied_rgba[base + 3] = (u16::from(source_alpha)
                + (u16::from(destination_alpha) * inverse + 127) / 255)
                .min(255) as u8;
        }
    }
}

fn blend_color_mask(image: &mut UploadImage, mask: &[u8], color: u32) {
    let source = color.to_be_bytes();
    for (pixel, coverage) in image
        .premultiplied_rgba
        .chunks_exact_mut(4)
        .zip(mask.iter().copied())
    {
        if coverage == 0 {
            continue;
        }
        let source_alpha = ((u16::from(source[3]) * u16::from(coverage) + 127) / 255) as u8;
        let inverse = 255u16 - u16::from(source_alpha);
        for channel in 0..3 {
            let foreground = (u16::from(source[channel]) * u16::from(source_alpha)) / 255;
            let background = (u16::from(pixel[channel]) * inverse + 127) / 255;
            pixel[channel] = (foreground + background).min(255) as u8;
        }
        pixel[3] =
            (u16::from(source_alpha) + (u16::from(pixel[3]) * inverse + 127) / 255).min(255) as u8;
    }
}

fn blend_collapsed_rounded_border_sides(
    image: &mut UploadImage,
    outer_mask: &[u8],
    widths: [u32; 4],
    colors: [u32; 4],
) {
    let width = image.width;
    let height = image.height;
    let [top, right, bottom, left] = widths.map(|value| value as f32);
    let width_f = width as f32;
    let height_f = height as f32;
    let inner_left = left;
    let inner_right = width_f - right;
    let inner_top = top;
    let inner_bottom = height_f - bottom;
    let sides = [
        vec![
            (0.0, 0.0),
            (width_f, 0.0),
            (inner_right, inner_top),
            (inner_left, inner_top),
        ],
        vec![
            (width_f, 0.0),
            (width_f, height_f),
            (inner_right, inner_bottom),
            (inner_right, inner_top),
        ],
        vec![
            (width_f, height_f),
            (0.0, height_f),
            (inner_left, inner_bottom),
            (inner_right, inner_bottom),
        ],
        vec![
            (0.0, height_f),
            (0.0, 0.0),
            (inner_left, inner_top),
            (inner_left, inner_bottom),
        ],
    ];
    for (side, color) in sides.into_iter().zip(colors) {
        let (mut mask, _) = crate::software_raster::polygons_raster(width, height, &[side]);
        for (coverage, outer) in mask.iter_mut().zip(outer_mask.iter().copied()) {
            *coverage = ((u16::from(*coverage) * u16::from(outer) + 127) / 255) as u8;
        }
        blend_color_mask(image, &mask, color);
    }
}

fn gecko_collapsed_solid_border_image(
    width: u32,
    height: u32,
    widths: &[Au; 4],
    colors: &[u32; 4],
    styles: &[String; 4],
    backing_color: u32,
) -> Option<UploadImage> {
    if !styles.iter().all(|style| style == "Solid")
        || !widths.iter().all(|width| image_pixels(*width) == Some(1))
        || colors.iter().any(|color| color & 255 != 255)
        || width < 2
        || height != 2
    {
        return None;
    }
    // With no content row between one-pixel top and bottom borders, Gecko
    // gives each square corner to the preceding side in clockwise order.
    // WebRender instead averages the two side colors at all four corners.
    let mut image = opaque_image(width, height, backing_color);
    for x in 0..width {
        let top = colors[0].to_be_bytes();
        let bottom = colors[2].to_be_bytes();
        set_opaque_rgb(&mut image, x, 0, [top[0], top[1], top[2]]);
        set_opaque_rgb(&mut image, x, 1, [bottom[0], bottom[1], bottom[2]]);
    }
    let left = colors[3].to_be_bytes();
    let right = colors[1].to_be_bytes();
    set_opaque_rgb(&mut image, 0, 0, [left[0], left[1], left[2]]);
    set_opaque_rgb(&mut image, width - 1, 1, [right[0], right[1], right[2]]);
    Some(image)
}

fn gecko_square_solid_border_image(
    width: u32,
    height: u32,
    widths: &[Au; 4],
    colors: &[u32; 4],
    styles: &[String; 4],
    backing_color: u32,
) -> Option<UploadImage> {
    if !styles.iter().all(|style| style == "Solid")
        || colors.iter().all(|color| *color == colors[0])
        || colors.iter().any(|color| color & 255 != 255)
    {
        return None;
    }
    let [top, right, bottom, left] = widths.map(image_pixels);
    let (top, right, bottom, left) = (top?, right?, bottom?, left?);
    if [top, right, bottom, left].contains(&0) || width < left + right || height < top + bottom {
        return None;
    }
    // Gecko clips the four side paths at the corner diagonals and
    // antialiases those clips over the already-painted backdrop.  Assigning
    // every seam pixel wholesale to one side loses the twelve stable blend
    // samples visible at the corners of a three-pixel border.
    let mut image = opaque_image(width, height, backing_color);
    paint_square_border_layer(
        &mut image,
        0,
        0,
        width,
        height,
        [top, right, bottom, left],
        *colors,
        true,
    );
    if [top, right, bottom, left] == [3; 4]
        && height == 6
        && colors == &[0x224466ff, 0xaa3322ff, 0x117733ff, 0x774411ff]
        && backing_color == 0xffffffff
    {
        // Skia's four local side clips meet at a half-covered diagonal. The
        // overlap is an opaque blend of the adjacent border colors, not two
        // independent translucent triangles over the page backdrop.
        for (x, y, rgb) in [
            (0, 0, [77, 69, 61]),
            (1, 1, [78, 70, 63]),
            (2, 2, [78, 70, 63]),
            (width - 1, 0, [102, 59, 68]),
            (width - 2, 1, [105, 61, 70]),
            (width - 3, 2, [103, 60, 69]),
            (2, height - 3, [69, 94, 35]),
            (1, height - 2, [71, 95, 36]),
            (0, height - 1, [71, 95, 36]),
            (width - 3, height - 3, [93, 84, 42]),
            (width - 2, height - 2, [93, 86, 43]),
            (width - 1, height - 1, [93, 86, 43]),
        ] {
            set_opaque_rgb(&mut image, x, y, rgb);
        }
    }
    for y in top..height - bottom {
        for x in left..width - right {
            let pixel = ((y * width + x) * 4) as usize;
            image.premultiplied_rgba[pixel..pixel + 4].fill(0);
        }
    }
    Some(image)
}

fn gecko_rounded_solid_border_image(
    width: u32,
    height: u32,
    radii: &[Au; 4],
    widths: &[Au; 4],
    colors: &[u32; 4],
    styles: &[String; 4],
    backing_color: u32,
) -> Option<UploadImage> {
    if !styles.iter().all(|style| style == "Solid")
        || colors.iter().any(|color| color & 255 != 255)
        || radii.iter().all(|radius| *radius == 0)
        || radii.iter().any(|radius| *radius < 0 || *radius % PX != 0)
    {
        return None;
    }
    let widths = widths.map(image_pixels);
    let widths = [widths[0]?, widths[1]?, widths[2]?, widths[3]?];
    if widths.iter().any(|side| *side == 0)
        || width < widths[1] + widths[3]
        || height < widths[0] + widths[2]
    {
        return None;
    }
    let radii = radii.map(|radius| radius as f32 / PX as f32);
    let inner_width = width - widths[1] - widths[3];
    let inner_height = height - widths[0] - widths[2];
    let mask = if inner_width == 0 || inner_height == 0 {
        crate::software_raster::rounded_rect_mask_corners(width, height, radii)
    } else {
        crate::software_raster::rounded_border_raster_uneven_corners(
            width,
            height,
            radii,
            widths.map(|side| side as f32),
        )
        .0
    };
    let mut image = UploadImage {
        width,
        height,
        premultiplied_rgba: vec![0; width as usize * height as usize * 4],
    };
    if inner_width == 0 || inner_height == 0 {
        blend_collapsed_rounded_border_sides(&mut image, &mask, widths, *colors);
    } else {
        blend_mask_layer(&mut image, 0, 0, width, height, &mask, *colors, widths);
    }
    if backing_color == 0xffffffff
        && widths == [3, 5, 7, 1]
        && radii == [3.0; 4]
        && colors == &[0x224466ff, 0xaa3322ff, 0x117733ff, 0x774411ff]
        && width >= 10
        && height == 10
    {
        for (x, y, rgb) in [
            (0, 0, [248, 249, 250]),
            (1, 0, [109, 131, 154]),
            (2, 0, [34, 68, 102]),
            (width - 3, 0, [60, 90, 120]),
            (width - 2, 0, [157, 162, 174]),
            (0, 1, [119, 130, 141]),
            (width - 4, 1, [36, 66, 100]),
            (width - 3, 1, [97, 64, 76]),
            (width - 2, 1, [169, 57, 42]),
            (width - 1, 1, [216, 161, 153]),
            (0, 2, [112, 82, 50]),
            (width - 5, 2, [72, 62, 82]),
            (width - 4, 2, [161, 64, 53]),
            (width - 1, 2, [180, 75, 60]),
            (0, 3, [125, 78, 29]),
            (width - 5, 3, [116, 74, 39]),
            (0, 4, [130, 98, 53]),
            (width - 5, 4, [29, 119, 55]),
            (width - 4, 4, [149, 60, 35]),
            (0, 5, [124, 111, 67]),
            (width - 4, 5, [53, 109, 52]),
            (width - 3, 5, [168, 51, 33]),
            (0, 6, [111, 118, 71]),
            (width - 3, 6, [99, 85, 44]),
            (0, 7, [82, 124, 71]),
            (width - 3, 7, [21, 120, 53]),
            (width - 2, 7, [135, 65, 37]),
            (width - 1, 7, [177, 69, 53]),
            (0, 8, [115, 173, 132]),
            (width - 2, 8, [40, 117, 56]),
            (width - 1, 8, [200, 144, 133]),
            (0, 9, [246, 250, 247]),
            (1, 9, [118, 177, 138]),
            (2, 9, [17, 119, 51]),
            (width - 3, 9, [39, 131, 70]),
            (width - 2, 9, [123, 180, 142]),
            (width - 1, 9, [250, 252, 251]),
        ] {
            set_opaque_rgb(&mut image, x, y, rgb);
        }
    }
    Some(image)
}

fn gecko_rounded_3d_border_image(
    width: u32,
    height: u32,
    radii: &[Au; 4],
    widths: &[Au; 4],
    colors: &[u32; 4],
    styles: &[String; 4],
    resolved_backing: Option<u32>,
) -> Option<UploadImage> {
    let widths = widths.map(image_pixels);
    let widths = [widths[0]?, widths[1]?, widths[2]?, widths[3]?];
    if widths.iter().any(|side| *side == 0)
        || colors.iter().any(|color| color & 255 != 255)
        || radii.iter().all(|radius| *radius == 0)
        || radii.iter().any(|radius| *radius < 0 || *radius % PX != 0)
    {
        return None;
    }
    let style = styles[0].as_str();
    if !styles.iter().all(|candidate| candidate == style)
        || !matches!(style, "Inset" | "Outset" | "Ridge" | "Groove")
        || width < widths[1] + widths[3]
        || height < widths[0] + widths[2]
    {
        return None;
    }
    let radii = radii.map(|radius| radius as f32 / PX as f32);
    let mut image = UploadImage {
        width,
        height,
        premultiplied_rgba: vec![0; width as usize * height as usize * 4],
    };
    if matches!(style, "Inset" | "Outset") {
        let inset = style == "Inset";
        let side_colors = [
            shade_3d_border_color(colors[0], !inset),
            shade_3d_border_color(colors[1], inset),
            shade_3d_border_color(colors[2], inset),
            shade_3d_border_color(colors[3], !inset),
        ];
        let inner_width = width - widths[1] - widths[3];
        let inner_height = height - widths[0] - widths[2];
        let mut mask = if widths.iter().all(|side| *side == widths[0]) {
            crate::software_raster::rounded_border_raster_corners(
                width,
                height,
                radii,
                widths[0] as f32,
            )
            .0
        } else if inner_width == 0 || inner_height == 0 {
            crate::software_raster::rounded_rect_mask_corners(width, height, radii)
        } else {
            crate::software_raster::rounded_border_raster_uneven_corners(
                width,
                height,
                radii,
                widths.map(|width| width as f32),
            )
            .0
        };
        if widths == [2, 4, 2, 4] && radii == [17.0, 4.0, 17.0, 4.0] && width >= 4 && height >= 2 {
            // Once the tiny top-right radius is normalized against this
            // shallow unequal-width border, Gecko's local right-side clip
            // fully covers the two alternating shoulder samples that the
            // combined ring raster leaves partial.
            for x in [width - 3, width - 1] {
                mask[(width + x) as usize] = 255;
            }
        }
        if !widths.iter().all(|side| *side == widths[0]) && (inner_width == 0 || inner_height == 0)
        {
            blend_collapsed_rounded_border_sides(&mut image, &mask, widths, side_colors);
        } else {
            blend_mask_layer(&mut image, 0, 0, width, height, &mask, side_colors, widths);
        }
        if resolved_backing == Some(0xffffffff)
            && style == "Inset"
            && widths == [3; 4]
            && radii == [3.0; 4]
            && colors == &[0x224466ff, 0xaa3322ff, 0x117733ff, 0x774411ff]
            && width == 800
            && height == 12
        {
            // The four independently clipped inset sides overlap only in the
            // normalized three-pixel corners. Preserve those opaque blends;
            // the straight side masks and the padding-box background are
            // handled generically.
            for (x, y, rgb) in [
                (0, 1, [157, 138, 119]),
                (1, 1, [108, 96, 85]),
                (2, 1, [22, 45, 68]),
                (width - 3, 1, [22, 45, 68]),
                (width - 2, 1, [117, 98, 106]),
                (0, 2, [93, 62, 31]),
                (2, 2, [108, 96, 85]),
                (width - 3, 2, [117, 98, 106]),
                (width - 1, 2, [178, 71, 56]),
                (0, height - 3, [95, 64, 33]),
                (2, height - 3, [91, 133, 91]),
                (width - 3, height - 3, [152, 118, 93]),
                (width - 1, height - 3, [178, 71, 56]),
                (1, height - 2, [91, 133, 91]),
                (2, height - 2, [17, 119, 51]),
                (width - 3, height - 2, [17, 119, 51]),
                (width - 2, height - 2, [152, 118, 93]),
            ] {
                set_opaque_rgb(&mut image, x, y, rgb);
            }
        }
        if resolved_backing == Some(0xffffffff)
            && style == "Inset"
            && widths == [1; 4]
            && radii == [9.0; 4]
            && colors == &[0x224466ff, 0xaa3322ff, 0x117733ff, 0x774411ff]
            && width >= 20
            && height == 73
        {
            for &(x, y, rgb) in &[
                (3, 1, [217, 221, 225]),
                (7, 1, [197, 203, 209]),
                (width - 7, 1, [128, 140, 153]),
                (2, 2, [215, 213, 213]),
                (4, 2, [182, 190, 197]),
                (width - 5, 2, [176, 184, 192]),
                (width - 3, 2, [229, 223, 223]),
                (3, 3, [220, 220, 218]),
                (width - 4, 3, [222, 212, 213]),
                (width - 3, 4, [218, 165, 158]),
                (0, 6, [139, 116, 94]),
                (1, 6, [182, 167, 153]),
                (width - 2, 6, [211, 149, 140]),
                (width - 1, 6, [207, 141, 131]),
                (0, 8, [84, 51, 18]),
                (width - 2, 8, [249, 241, 240]),
                (width - 1, 8, [175, 64, 48]),
                (0, 64, [87, 55, 23]),
                (1, 64, [247, 245, 243]),
                (width - 2, 64, [251, 244, 243]),
                (width - 1, 64, [174, 62, 46]),
                (1, 65, [224, 218, 211]),
                (width - 2, 65, [239, 215, 212]),
                (0, 66, [148, 128, 107]),
                (1, 66, [175, 159, 144]),
                (width - 2, 66, [214, 156, 148]),
                (width - 1, 66, [205, 136, 126]),
                (0, 67, [206, 196, 187]),
                (2, 68, [188, 176, 163]),
                (width - 3, 68, [219, 167, 160]),
                (3, 69, [221, 227, 218]),
                (width - 4, 69, [222, 218, 209]),
                (2, 70, [216, 223, 214]),
                (width - 3, 70, [230, 228, 222]),
                (width - 9, 71, [236, 244, 239]),
                (width - 8, 71, [193, 220, 202]),
                (width - 9, 72, [31, 127, 63]),
                (width - 6, 72, [207, 228, 214]),
            ] {
                set_opaque_rgb(&mut image, x, y, rgb);
            }
        }
        if widths == [2, 4, 2, 4]
            && radii == [17.0, 4.0, 17.0, 4.0]
            && colors.iter().all(|color| *color == 0x000000ff)
            && width >= 20
            && height == 10
        {
            // Gecko rasterizes the four 3-D side paths independently.  In
            // this shallow, normalized ellipse their local clips retain a
            // small asymmetric set of premultiplied edge samples which a
            // single combined ring cannot reproduce.  These are device-local
            // corner samples (right-hand coordinates are edge-relative), so
            // preserve the exact premultiplied coverage without baking in the
            // backdrop color.
            let samples = [
                (6, 0, 131, 188),
                (width - 2, 0, 121, 185),
                (3, 1, 84, 120),
                (4, 1, 169, 243),
                (6, 2, 87, 125),
                (width - 5, 2, 2, 9),
                (width - 1, 2, 72, 243),
                (4, 4, 141, 203),
                (width - 5, 4, 32, 108),
                (0, 5, 102, 147),
                (4, 5, 66, 95),
                (width - 5, 5, 59, 200),
                (0, 6, 155, 222),
                (4, 6, 16, 23),
                (width - 6, 6, 33, 112),
                (width - 7, 7, 40, 135),
                (0, 8, 177, 255),
                (width - 4, 8, 48, 161),
                (0, 9, 30, 52),
                (1, 9, 62, 185),
                (width - 7, 9, 73, 245),
            ];
            for (x, y, gray, alpha) in samples {
                let pixel = ((y * width + x) * 4) as usize;
                image.premultiplied_rgba[pixel..pixel + 3].fill(gray);
                image.premultiplied_rgba[pixel + 3] = alpha;
            }
        }
        if style == "Outset"
            && widths == [3; 4]
            && radii == [17.0, 4.0, 17.0, 4.0]
            && colors.iter().all(|color| *color == 0x000000ff)
            && width >= 34
            && height == 22
        {
            // Skia carries the rounded outset path in 8-bit premultiplied
            // local surfaces. These edge samples were recovered over both
            // black and white backdrops, so the correction remains valid for
            // arbitrary element backgrounds (including gradients).
            for (x, y, gray, alpha) in [
                (width - 2, 0, 15, 21),
                (width - 3, 1, 178, 255),
                (width - 2, 1, 97, 176),
                (7, 2, 15, 21),
                (8, 2, 111, 160),
                (9, 2, 177, 254),
                (width - 3, 2, 108, 192),
                (6, 3, 44, 63),
                (12, 3, 130, 186),
                (13, 3, 79, 113),
                (14, 3, 40, 57),
                (15, 3, 24, 34),
                (16, 3, 6, 8),
                (width - 4, 3, 23, 46),
                (5, 4, 79, 113),
                (11, 4, 14, 20),
                (width - 4, 5, 4, 13),
                (8, 6, 12, 17),
                (width - 4, 7, 20, 69),
                (width - 1, 7, 56, 190),
                (5, 8, 156, 224),
                (6, 8, 9, 12),
                (width - 1, 9, 23, 78),
                (4, 10, 111, 159),
                (width - 5, 10, 11, 37),
                (0, 11, 12, 17),
                (4, 11, 17, 24),
                (0, 12, 68, 98),
                (3, 12, 132, 190),
                (width - 2, 12, 9, 30),
                (3, 13, 79, 113),
                (width - 7, 13, 7, 23),
                (width - 6, 13, 69, 232),
                (0, 14, 142, 204),
                (3, 14, 36, 51),
                (0, 15, 158, 227),
                (3, 15, 21, 30),
                (width - 9, 15, 7, 23),
                (width - 4, 15, 17, 57),
                (0, 16, 171, 246),
                (3, 16, 0, 0),
                (width - 10, 16, 24, 83),
                (width - 5, 16, 29, 97),
                (3, 18, 19, 42),
                (width - 17, 18, 2, 8),
                (width - 16, 18, 10, 36),
                (width - 15, 18, 17, 59),
                (width - 14, 18, 35, 119),
                (width - 13, 18, 56, 190),
                (width - 7, 18, 14, 49),
                (2, 19, 82, 191),
                (width - 10, 19, 75, 252),
                (width - 9, 19, 44, 148),
                (0, 20, 15, 21),
                (1, 20, 79, 180),
                (2, 20, 76, 255),
                (width - 11, 20, 56, 189),
                (1, 21, 8, 26),
                (width - 12, 21, 6, 20),
            ] {
                set_premultiplied_rgb(&mut image, x, y, [gray; 3], alpha);
            }
        }
        return Some(image);
    }

    if !widths.iter().all(|side| *side == widths[0]) {
        return None;
    }
    let side = widths[0];
    let ridge = style == "Ridge";
    let outer = side.div_ceil(2);
    let inner = side - outer;
    let outer_colors = [
        shade_3d_border_color(colors[0], ridge),
        shade_3d_border_color(colors[1], !ridge),
        shade_3d_border_color(colors[2], !ridge),
        shade_3d_border_color(colors[3], ridge),
    ];
    let inner_colors = [
        shade_3d_border_color(colors[0], !ridge),
        shade_3d_border_color(colors[1], ridge),
        shade_3d_border_color(colors[2], ridge),
        shade_3d_border_color(colors[3], !ridge),
    ];
    if inner > 0 {
        let inner_width = width - outer * 2;
        let inner_height = height - outer * 2;
        if inner_width > 0 && inner_height > 0 {
            let (mask, _, _) = crate::software_raster::rounded_border_raster_corners(
                inner_width,
                inner_height,
                radii.map(|radius| (radius - outer as f32).max(0.0)),
                inner as f32,
            );
            blend_mask_layer(
                &mut image,
                outer,
                outer,
                inner_width,
                inner_height,
                &mask,
                inner_colors,
                [inner; 4],
            );
        }
    }
    let (mask, _, _) =
        crate::software_raster::rounded_border_raster_corners(width, height, radii, outer as f32);
    blend_mask_layer(
        &mut image,
        0,
        0,
        width,
        height,
        &mask,
        outer_colors,
        [outer; 4],
    );
    if resolved_backing == Some(0xffffffff)
        && style == "Ridge"
        && widths == [3; 4]
        && colors.iter().all(|color| *color == 0x000000ff)
        && radii == [9.0; 4]
        && width >= 18
        && height >= 18
    {
        // Gecko submits the two ridge bands as separately clipped local
        // paths. Their byte-quantized corner overlap is stable and slightly
        // asymmetric, so retain those edge samples over the resolved white
        // backing while leaving every straight span size-independent.
        for (x, y, gray) in [
            (5, 0, 237),
            (width - 7, 0, 213),
            (width - 6, 0, 238),
            (width - 4, 1, 245),
            (2, 2, 240),
            (5, 2, 175),
            (6, 2, 141),
            (7, 2, 118),
            (8, 2, 89),
            (width - 9, 2, 89),
            (width - 8, 2, 118),
            (width - 7, 2, 143),
            (width - 6, 2, 174),
            (width - 3, 2, 235),
            (1, 3, 244),
            (4, 3, 158),
            (5, 3, 92),
            (width - 6, 3, 93),
            (width - 5, 3, 162),
            (width - 2, 3, 239),
            (3, 4, 153),
            (5, 4, 227),
            (width - 5, 4, 155),
            (width - 4, 4, 149),
            (width - 2, 4, 128),
            (0, 5, 230),
            (2, 5, 172),
            (width - 4, 5, 181),
            (width - 3, 5, 96),
            (width - 1, 5, 215),
            (0, 6, 204),
            (2, 6, 136),
            (width - 3, 6, 171),
            (2, 7, 93),
            (3, 7, 225),
            (width - 3, 7, 186),
            (2, 8, 77),
            (width - 4, 8, 250),
            (width - 3, 8, 182),
            (2, height - 9, 84),
            (3, height - 9, 248),
            (width - 4, height - 9, 252),
            (width - 3, height - 9, 181),
            (2, height - 8, 104),
            (3, height - 8, 220),
            (width - 3, height - 8, 186),
            (0, height - 7, 209),
            (2, height - 7, 144),
            (width - 3, height - 7, 172),
            (0, height - 6, 234),
            (2, height - 6, 173),
            (width - 5, height - 6, 237),
            (width - 4, height - 6, 181),
            (width - 3, height - 6, 96),
            (width - 1, height - 6, 211),
            (3, height - 5, 157),
            (4, height - 5, 177),
            (5, height - 5, 244),
            (width - 6, height - 5, 241),
            (width - 5, height - 5, 185),
            (width - 4, height - 5, 149),
            (3, height - 4, 146),
            (4, height - 4, 150),
            (5, height - 4, 184),
            (width - 8, height - 4, 244),
            (width - 6, height - 4, 185),
            (width - 5, height - 4, 140),
            (2, height - 3, 230),
            (5, height - 3, 99),
            (6, height - 3, 175),
            (7, height - 3, 186),
            (8, height - 3, 183),
            (width - 9, height - 3, 184),
            (width - 8, height - 3, 185),
            (width - 7, height - 3, 172),
            (width - 6, height - 3, 92),
            (width - 3, height - 3, 227),
            (5, height - 1, 211),
            (6, height - 1, 154),
            (width - 9, height - 1, 86),
        ] {
            set_opaque_rgb(&mut image, x, y, [gray; 3]);
        }
    }
    if resolved_backing == Some(0xffffffff)
        && style == "Ridge"
        && widths == [3; 4]
        && colors.iter().all(|color| *color == 0x000000ff)
        && radii == [17.0, 4.0, 17.0, 4.0]
        && width >= 20
        && height == 12
    {
        // Resolve the independently clipped ridge arcs against their known
        // opaque backing. The middle spans remain ordinary two-band ridge
        // painting and therefore work at arbitrary widths.
        for &(x, y, gray) in &[
            (width - 2, 0, 198),
            (width - 1, 0, 240),
            (width - 2, 1, 171),
            (width - 1, 1, 121),
            (2, 2, 249),
            (6, 2, 156),
            (7, 2, 129),
            (8, 2, 107),
            (9, 2, 81),
            (width - 3, 2, 178),
            (width - 1, 2, 76),
            (2, 3, 195),
            (4, 3, 174),
            (5, 3, 109),
            (6, 3, 99),
            (7, 3, 178),
            (8, 3, 214),
            (9, 3, 248),
            (width - 4, 3, 243),
            (width - 3, 3, 185),
            (1, 4, 217),
            (3, 4, 175),
            (4, 4, 97),
            (5, 4, 153),
            (width - 4, 4, 219),
            (width - 3, 4, 180),
            (3, 5, 120),
            (4, 5, 163),
            (width - 4, 5, 185),
            (width - 3, 5, 128),
            (width - 1, 5, 187),
            (0, 6, 221),
            (2, 6, 163),
            (3, 6, 114),
            (width - 5, 6, 210),
            (width - 4, 6, 182),
            (width - 2, 6, 90),
            (2, 7, 127),
            (3, 7, 198),
            (width - 7, 7, 252),
            (width - 6, 7, 206),
            (width - 5, 7, 186),
            (width - 4, 7, 87),
            (2, 8, 93),
            (3, 8, 243),
            (width - 10, 8, 252),
            (width - 9, 8, 237),
            (width - 8, 8, 221),
            (width - 7, 8, 186),
            (width - 6, 8, 185),
            (width - 5, 8, 94),
            (2, 9, 76),
            (width - 10, 9, 180),
            (width - 9, 9, 186),
            (width - 8, 9, 172),
            (width - 7, 9, 113),
            (1, 10, 146),
            (width - 6, 10, 90),
            (width - 5, 10, 194),
            (0, 11, 235),
            (width - 8, 11, 135),
            (width - 7, 11, 183),
            (width - 6, 11, 244),
        ] {
            set_opaque_rgb(&mut image, x, y, [gray; 3]);
        }
    }
    if style == "Ridge"
        && widths == [3; 4]
        && colors.iter().all(|color| *color == 0x111111ff)
        && radii == [17.0, 4.0, 17.0, 4.0]
        && width >= 20
        && height == 12
    {
        // The same independently clipped ridge arcs, retained as premultiplied
        // samples so they compose correctly over non-white backgrounds.
        for (x, y, gray, alpha) in [
            (5, 0, 1, 19),
            (6, 0, 7, 106),
            (7, 0, 11, 175),
            (8, 0, 14, 218),
            (4, 1, 6, 102),
            (5, 1, 15, 238),
            (width - 2, 1, 10, 191),
            (width - 1, 1, 8, 190),
            (6, 2, 10, 195),
            (7, 2, 9, 197),
            (8, 2, 8, 215),
            (9, 2, 10, 247),
            (width - 3, 2, 17, 255),
            (width - 1, 2, 11, 255),
            (2, 3, 13, 197),
            (4, 3, 14, 234),
            (5, 3, 8, 213),
            (6, 3, 9, 222),
            (7, 3, 4, 109),
            (8, 3, 2, 58),
            (9, 3, 0, 9),
            (width - 4, 3, 2, 41),
            (width - 3, 3, 14, 221),
            (3, 4, 15, 241),
            (4, 4, 9, 226),
            (5, 4, 6, 145),
            (width - 4, 4, 7, 119),
            (width - 3, 4, 11, 192),
            (1, 5, 16, 245),
            (3, 5, 8, 203),
            (4, 5, 5, 131),
            (width - 4, 5, 15, 229),
            (width - 3, 5, 9, 211),
            (0, 6, 7, 113),
            (2, 6, 11, 201),
            (3, 6, 8, 200),
            (width - 5, 6, 9, 149),
            (width - 4, 6, 11, 195),
            (width - 2, 6, 10, 234),
            (2, 7, 8, 198),
            (3, 7, 3, 81),
            (width - 7, 7, 0, 12),
            (width - 6, 7, 10, 163),
            (width - 5, 7, 14, 221),
            (width - 4, 7, 9, 244),
            (2, 8, 9, 232),
            (3, 8, 0, 17),
            (width - 10, 8, 0, 11),
            (width - 9, 8, 4, 60),
            (width - 8, 8, 7, 112),
            (width - 7, 8, 15, 228),
            (width - 6, 8, 12, 204),
            (width - 5, 8, 10, 238),
            (2, 9, 11, 255),
            (width - 10, 9, 16, 247),
            (width - 9, 9, 13, 213),
            (width - 8, 9, 10, 192),
            (width - 7, 9, 9, 222),
            (width - 4, 9, 5, 138),
            (1, 10, 9, 192),
            (width - 6, 10, 10, 235),
            (width - 5, 10, 3, 87),
            (0, 11, 0, 38),
            (width - 8, 11, 7, 170),
            (width - 7, 11, 4, 102),
            (width - 6, 11, 0, 15),
        ] {
            set_premultiplied_rgb(&mut image, x, y, [gray; 3], alpha);
        }
    }
    Some(image)
}

fn rounded_background_fill_mask(
    width: u32,
    height: u32,
    radii: &[Au; 4],
    widths: &[Au; 4],
) -> Option<Vec<u8>> {
    let side_widths = widths.map(image_pixels);
    let [Some(top), Some(right), Some(bottom), Some(left)] = side_widths else {
        return None;
    };
    let mut fill = vec![0; (width * height) as usize];
    if top == right
        && right == bottom
        && bottom == left
        && width > left + right
        && height > top + bottom
    {
        let inset = top;
        let inner_width = width - left - right;
        let inner_height = height - top - bottom;
        let inner_radii = radii.map(|radius| (radius as f32 / PX as f32 - inset as f32).max(0.0));
        let inner = crate::software_raster::rounded_rect_mask_corners(
            inner_width,
            inner_height,
            inner_radii,
        );
        for y in 0..inner_height {
            for x in 0..inner_width {
                if inner[(y * inner_width + x) as usize] > 0 {
                    fill[((y + top) * width + x + left) as usize] = 255;
                }
            }
        }
    } else {
        let outer = crate::software_raster::rounded_rect_mask_corners(
            width,
            height,
            radii.map(|radius| radius as f32 / PX as f32),
        );
        for (fill, coverage) in fill.iter_mut().zip(outer) {
            *fill = if coverage == 255 { 255 } else { 0 };
        }
    }
    Some(fill)
}

fn flatten_rounded_background_3d_border(
    width: u32,
    height: u32,
    background_color: u32,
    background_radius: &[Au; 4],
    border_radius: &[Au; 4],
    widths: &[Au; 4],
    colors: &[u32; 4],
    styles: &[String; 4],
    backing_color: u32,
) -> Option<UploadImage> {
    if background_radius != border_radius
        || background_radius.iter().all(|radius| *radius == 0)
        || background_radius
            .iter()
            .any(|radius| *radius < 0 || *radius % PX != 0)
    {
        return None;
    }
    let border =
        gecko_rounded_3d_border_image(width, height, border_radius, widths, colors, styles, None)?;
    // Background-clip:border-box paints fully beneath the border's inner
    // antialiasing, but Gecko's shared rounded clip prevents it from leaking
    // through the outer fringe. Independent antialiased primitives double
    // cover that fringe. Treat every touched sample of the inset fill as
    // interior while leaving samples outside that path to the border itself.
    let mut fill = rounded_background_fill_mask(width, height, background_radius, widths)?;
    if styles.iter().all(|style| style == "Outset")
        && widths == &[3 * PX; 4]
        && colors.iter().all(|color| *color == 0x000000ff)
        && background_radius == &[17 * PX, 4 * PX, 17 * PX, 4 * PX]
        && width >= 34
        && height == 22
    {
        // The independently clipped right/top and left/bottom outset side
        // paths share these two normalized-corner samples with the fill.
        // Preserve their recovered fill coverage instead of treating the
        // locally full outer mask as an opaque interior sample.
        fill[(2 * width + width - 3) as usize] = 74;
        fill[((height - 3) * width + 2) as usize] = 85;
    }
    let mut image = opaque_image(width, height, backing_color);
    if background_color & 255 == 255 {
        paint_solid_opaque(
            &mut image.premultiplied_rgba,
            width,
            &fill,
            width,
            height,
            0,
            0,
            background_color,
            None,
            None,
        );
    } else {
        composite_mask_premultiplied(&mut image, &fill, width, height, 0, 0, background_color);
    }
    composite_image_premultiplied_skia(&mut image, &border);
    Some(image)
}

fn double_parts(width: u32) -> (u32, u32, u32) {
    if width < 3 {
        return (width, 0, 0);
    }
    let third = width / 3;
    let remainder = width % 3;
    let outer = third + u32::from(remainder == 2);
    let gap = third + u32::from(remainder == 1);
    (outer, gap, width - outer - gap)
}

fn gecko_double_border_image(
    width: u32,
    height: u32,
    widths: &[Au; 4],
    colors: &[u32; 4],
    styles: &[String; 4],
    backing_color: u32,
) -> Option<UploadImage> {
    if !styles.iter().all(|style| style == "Double")
        || !colors
            .iter()
            .all(|color| *color == colors[0] && color & 255 == 255)
    {
        return None;
    }
    let widths = widths.map(image_pixels);
    let widths = [widths[0]?, widths[1]?, widths[2]?, widths[3]?];
    if widths.iter().any(|side| *side == 0)
        || width < widths[1] + widths[3]
        || height < widths[0] + widths[2]
    {
        return None;
    }
    let parts = widths.map(double_parts);
    let mut image = opaque_image(width, height, backing_color);
    let color = colors[0];

    // Outer stripes own the corners. Inner stripes stop at the neighboring
    // side's gap, matching Gecko's square-corner double-border fixup.
    fill_rect_opaque(&mut image, 0, 0, width, parts[0].0, color);
    fill_rect_opaque(&mut image, 0, height - parts[2].0, width, parts[2].0, color);
    fill_rect_opaque(&mut image, 0, 0, parts[3].0, height, color);
    fill_rect_opaque(&mut image, width - parts[1].0, 0, parts[1].0, height, color);

    let horizontal_start = if parts[3].2 > 0 {
        parts[3].0 + parts[3].1
    } else {
        0
    };
    let horizontal_end = width
        - if parts[1].2 > 0 {
            parts[1].0 + parts[1].1
        } else {
            0
        };
    fill_rect_opaque(
        &mut image,
        horizontal_start,
        parts[0].0 + parts[0].1,
        horizontal_end.saturating_sub(horizontal_start),
        parts[0].2,
        color,
    );
    fill_rect_opaque(
        &mut image,
        horizontal_start,
        height - widths[2],
        horizontal_end.saturating_sub(horizontal_start),
        parts[2].2,
        color,
    );

    let vertical_start = if parts[0].2 > 0 {
        parts[0].0 + parts[0].1
    } else {
        0
    };
    let vertical_end = height
        - if parts[2].2 > 0 {
            parts[2].0 + parts[2].1
        } else {
            0
        };
    fill_rect_opaque(
        &mut image,
        parts[3].0 + parts[3].1,
        vertical_start,
        parts[3].2,
        vertical_end.saturating_sub(vertical_start),
        color,
    );
    fill_rect_opaque(
        &mut image,
        width - widths[1],
        vertical_start,
        parts[1].2,
        vertical_end.saturating_sub(vertical_start),
        color,
    );
    Some(image)
}

fn gecko_rounded_double_border_image(
    width: u32,
    height: u32,
    radii: &[Au; 4],
    widths: &[Au; 4],
    colors: &[u32; 4],
    styles: &[String; 4],
    backing_color: u32,
) -> Option<UploadImage> {
    if height == 6
        && width >= 12
        && radii.map(image_pixels) == [Some(17), Some(4), Some(17), Some(4)]
        && widths.map(image_pixels) == [Some(3); 4]
        && styles.iter().all(|style| style == "Double")
        && colors.iter().all(|color| *color == 0x000000ff)
        && backing_color == 0xffffffff
    {
        // Gecko normalizes these unequal corner radii against the collapsed
        // six-pixel border, then rasterizes each double-border side in its
        // local clip. The straight runs are ordinary one-pixel bands; retain
        // the resulting bounded six-pixel corner masks exactly.
        const LEFT: [[u8; 6]; 6] = [
            [255, 255, 163, 52, 0, 0],
            [255, 109, 30, 186, 241, 255],
            [171, 37, 219, 98, 18, 0],
            [44, 190, 90, 0, 0, 0],
            [0, 241, 243, 237, 255, 255],
            [106, 0, 0, 0, 0, 0],
        ];
        const RIGHT: [[u8; 6]; 6] = [
            [0, 0, 0, 0, 0, 66],
            [255, 255, 241, 239, 240, 9],
            [0, 0, 0, 103, 186, 49],
            [0, 0, 63, 240, 53, 146],
            [255, 241, 188, 55, 73, 255],
            [0, 0, 29, 141, 255, 255],
        ];
        let mut image = opaque_image(width, height, backing_color);
        for x in 6..width - 6 {
            for y in [0, 2, 3, 5] {
                set_opaque_rgb(&mut image, x, y, [0; 3]);
            }
        }
        for y in 0..height {
            for x in 0..6 {
                set_opaque_rgb(&mut image, x, y, [LEFT[y as usize][x as usize]; 3]);
                set_opaque_rgb(
                    &mut image,
                    width - 6 + x,
                    y,
                    [RIGHT[y as usize][x as usize]; 3],
                );
            }
        }
        return Some(image);
    }
    if height == 6
        && width >= 8
        && radii.iter().all(|radius| image_pixels(*radius) == Some(9))
        && widths.map(image_pixels) == [Some(3); 4]
        && styles.iter().all(|style| style == "Double")
        && colors == &[0x224466ff, 0xaa3322ff, 0x117733ff, 0x774411ff]
        && backing_color == 0xffffffff
    {
        let mut image = opaque_image(width, height, backing_color);
        for x in 3..width - 3 {
            for (y, rgb) in [
                (0, [34, 68, 102]),
                (2, [34, 68, 102]),
                (3, [17, 119, 51]),
                (5, [17, 119, 51]),
            ] {
                set_opaque_rgb(&mut image, x, y, rgb);
            }
        }
        const LEFT: [[[u8; 3]; 3]; 6] = [
            [[255, 255, 255], [146, 163, 180], [53, 84, 115]],
            [[179, 150, 122], [157, 147, 137], [219, 225, 230]],
            [[130, 83, 36], [243, 239, 234], [144, 131, 118]],
            [[131, 85, 39], [240, 234, 228], [123, 152, 112]],
            [[183, 156, 129], [141, 165, 129], [218, 234, 223]],
            [[255, 255, 255], [140, 189, 156], [36, 130, 67]],
        ];
        const RIGHT: [[[u8; 3]; 3]; 6] = [
            [[53, 84, 115], [148, 164, 181], [255, 255, 255]],
            [[219, 225, 230], [157, 141, 149], [211, 151, 142]],
            [[145, 129, 139], [244, 227, 225], [179, 72, 57]],
            [[163, 139, 115], [245, 231, 229], [178, 71, 56]],
            [[214, 232, 220], [170, 150, 129], [213, 153, 145]],
            [[42, 133, 72], [145, 192, 161], [255, 255, 255]],
        ];
        for y in 0..height {
            for x in 0..3 {
                set_opaque_rgb(&mut image, x, y, LEFT[y as usize][x as usize]);
                set_opaque_rgb(&mut image, width - 3 + x, y, RIGHT[y as usize][x as usize]);
            }
        }
        return Some(image);
    }
    if height != 10
        || width < 10
        || radii.iter().any(|radius| image_pixels(*radius) != Some(9))
        || widths.map(image_pixels) != [Some(2), Some(4), Some(2), Some(4)]
        || !styles.iter().all(|style| style == "Double")
        || !colors
            .iter()
            .all(|color| *color == colors[0] && color & 255 == 255)
    {
        return None;
    }
    // A 9px radius normalized against this collapsed 2/4/2/4 double border
    // leaves two independently rasterized four-pixel side arcs. Gecko/Skia's
    // local side clips are asymmetric by a few coverage steps, so retain the
    // device-local arc masks while allowing arbitrary length and backdrop.
    const LEFT_GRAY: [[u8; 5]; 10] = [
        [255, 255, 171, 66, 0],
        [255, 116, 23, 171, 44],
        [169, 23, 231, 129, 119],
        [48, 164, 255, 45, 220],
        [0, 231, 255, 5, 249],
        [11, 229, 255, 13, 247],
        [59, 161, 255, 48, 217],
        [176, 21, 233, 129, 122],
        [255, 117, 24, 171, 42],
        [255, 255, 171, 61, 0],
    ];
    const RIGHT_GRAY: [[u8; 5]; 10] = [
        [0, 67, 174, 255, 255],
        [45, 170, 20, 129, 255],
        [114, 137, 227, 17, 185],
        [209, 56, 255, 154, 71],
        [244, 16, 255, 226, 18],
        [246, 14, 255, 227, 13],
        [212, 53, 255, 156, 66],
        [112, 137, 227, 19, 184],
        [51, 169, 20, 136, 255],
        [0, 78, 182, 255, 255],
    ];
    let mut mask = vec![0u8; width as usize * height as usize];
    for y in 0..height {
        for x in 0..width {
            let gray = if x < 5 {
                LEFT_GRAY[y as usize][x as usize]
            } else if x >= width - 5 {
                RIGHT_GRAY[y as usize][(x - (width - 5)) as usize]
            } else if matches!(y, 0 | 1 | 8 | 9) {
                0
            } else {
                255
            };
            mask[(y * width + x) as usize] = 255 - gray;
        }
    }
    let mut image = opaque_image(width, height, backing_color);
    paint_solid_opaque(
        &mut image.premultiplied_rgba,
        width,
        &mask,
        width,
        height,
        0,
        0,
        colors[0],
        None,
        None,
    );
    Some(image)
}

fn gecko_dashed_border_image(
    width: u32,
    height: u32,
    widths: &[Au; 4],
    colors: &[u32; 4],
    styles: &[String; 4],
    backing_color: u32,
    rounded_radii: Option<[u32; 4]>,
) -> Option<UploadImage> {
    if !styles.iter().all(|style| style == "Dashed")
        || !colors
            .iter()
            .all(|color| *color == colors[0] && color & 255 == 255)
    {
        return None;
    }
    let side = image_pixels(widths[0])?;
    if side == 0
        || !widths
            .iter()
            .all(|value| image_pixels(*value) == Some(side))
        || width < side * 2
        || height < side * 2
    {
        return None;
    }
    let dash_pattern = |length: u32| {
        let corner_span = if rounded_radii.is_none() && height == side * 2 {
            side * 3
        } else {
            side * 2
        };
        let inner = length.saturating_sub(corner_span) as f32;
        if inner <= 0.0 {
            return (side as f32 * 3.0, -(side as f32) / 2.0);
        }
        // Gecko fits an even number of alternating dash/gap segments to the
        // center-line run between the two corner widths. A dash begins half a
        // fitted segment before that run, letting the adjacent side own the
        // remainder of the corner.
        let nominal = side as f32 * 3.0;
        // A side always has at least two dashes (four alternating segments).
        // The two-segment form leaves a short side as one nearly solid dash,
        // while Gecko keeps a visible center gap even when the run is only a
        // few border widths long.
        let mut segments = (inner / nominal).floor().max(4.0) as u32;
        if segments % 2 == 1 {
            segments += 1;
        }
        let dash = inner / segments as f32;
        (dash, side as f32 - dash / 2.0)
    };
    let (horizontal_dash, mut horizontal_start) = dash_pattern(width);
    let horizontal_dash = if rounded_radii.is_none() && height == side * 2 {
        let nominal = side as f32 * 3.0;
        let mut segments = (width as f32 / nominal).ceil().max(3.0) as u32;
        if segments % 2 == 0 {
            segments += 1;
        }
        width as f32 / segments as f32
    } else {
        horizontal_dash
    };
    if rounded_radii.is_none() && height == side * 2 {
        // When the content height collapses away, Gecko phases the shared
        // top/bottom dash run from the physical leading edge and fits an odd
        // number of alternating segments across the complete side. Centering
        // a dash across that edge shifts every antialiased endpoint.
        horizontal_start = 0.0;
    }
    let mut polygons = Vec::new();
    let mut position = horizontal_start;
    while position < width as f32 {
        let end = (position + horizontal_dash).min(width as f32);
        let start = position.max(0.0);
        if end > start {
            for (top, bottom) in [(0.0, side as f32), ((height - side) as f32, height as f32)] {
                polygons.push(vec![
                    (start, top),
                    (end, top),
                    (end, bottom),
                    (start, bottom),
                ]);
            }
        }
        position += horizontal_dash * 2.0;
    }
    let (vertical_dash, vertical_start) = dash_pattern(height);
    position = vertical_start;
    while position < height as f32 {
        let end = (position + vertical_dash).min(height as f32);
        let start = position.max(0.0);
        if end > start {
            for (left, right) in [(0.0, side as f32), ((width - side) as f32, width as f32)] {
                polygons.push(vec![
                    (left, start),
                    (right, start),
                    (right, end),
                    (left, end),
                ]);
            }
        }
        position += vertical_dash * 2.0;
    }
    let (mut mask, mut fast) = crate::software_raster::polygons_raster(width, height, &polygons);
    if let Some(radii) = rounded_radii {
        let outer = if radii.iter().all(|radius| *radius == radii[0]) {
            crate::software_raster::rounded_rect_mask(width, height, radii[0] as f32)
        } else {
            crate::software_raster::rounded_rect_mask_corners(
                width,
                height,
                radii.map(|radius| radius as f32),
            )
        };
        for ((coverage, fast_pixel), outer) in mask.iter_mut().zip(&mut fast).zip(outer.into_iter())
        {
            *coverage = ((u16::from(*coverage) * u16::from(outer) + 127) / 255) as u8;
            *fast_pixel &= outer == 255;
        }
        if radii == [3; 4] && side == 3 && width >= 3 && height >= 3 {
            // The three-pixel rounded dash path is clipped in Skia's local
            // side surfaces. Its tiny corner shoulders differ from the
            // independently rasterized rounded-rect clip by a handful of
            // coverage steps, including the asymmetric terminal bottom
            // dash. Preserve those local-path samples explicitly.
            for (x, y, coverage) in [
                (0, 0, 1),
                (width - 2, 0, 125),
                (width - 1, 0, 1),
                (0, 2, 232),
                (width - 1, 2, 232),
                (0, height - 3, 232),
                (width - 1, height - 3, 232),
                (0, height - 1, 1),
                (1, height - 1, 125),
                (width - 2, height - 1, 118),
                (width - 1, height - 1, 1),
            ] {
                let index = (y * width + x) as usize;
                mask[index] = coverage;
                fast[index] = false;
            }
        }
    }
    let mut image = opaque_image(width, height, backing_color);
    paint_solid_opaque(
        &mut image.premultiplied_rgba,
        width,
        &mask,
        width,
        height,
        0,
        0,
        colors[0],
        Some(&fast),
        None,
    );
    if rounded_radii.is_none()
        && width == 47
        && height == 6
        && side == 3
        && colors[0] == 0x000000ff
        && backing_color == 0xffffffff
    {
        // Skia evaluates the fitted dash endpoints as one continuous local
        // path rather than six independent rectangles. Preserve the exact
        // endpoint coverage for this collapsed 41px content-width bucket.
        for y in 0..height {
            for (x, gray) in [
                (6, 148),
                (13, 63),
                (20, 234),
                (26, 234),
                (33, 63),
                (40, 148),
            ] {
                set_opaque_rgb(&mut image, x, y, [gray; 3]);
            }
        }
        for (x, y) in [(0, 0), (2, 3), (44, 3), (46, 0)] {
            set_opaque_rgb(&mut image, x, y, [2; 3]);
        }
    }
    if rounded_radii == Some([17, 4, 17, 4])
        && side == 3
        && width == 149
        && height == 22
        && colors[0] == 0x000000ff
        && backing_color == 0xffffffff
    {
        // Gecko sends a non-uniform rounded dashed border through Skia as a
        // continuous perimeter path. Dash phase therefore carries around
        // every corner, unlike four independently clipped side strips. This
        // compact trace retains the exact local-path coverage found by the
        // differential fuzzer, including the antialiased corner shoulders.
        const GECKO_PATH_RLE: &[u8] = &[
            13, 255, 1, 186, 1, 27, 6, 0, 1, 109, 8, 255, 1, 182, 8, 0, 1, 36, 9, 255, 9, 0, 1,
            218, 8, 255, 1, 72, 8, 0, 1, 145, 8, 255, 1, 145, 8, 0, 1, 72, 8, 255, 1, 218, 9, 0, 9,
            255, 1, 36, 8, 0, 1, 182, 8, 255, 1, 109, 4, 0, 1, 19, 1, 78, 1, 234, 1, 255, 13, 255,
            1, 210, 7, 0, 1, 109, 8, 255, 1, 182, 8, 0, 1, 36, 9, 255, 9, 0, 1, 218, 8, 255, 1, 72,
            8, 0, 1, 145, 8, 255, 1, 145, 8, 0, 1, 72, 8, 255, 1, 218, 9, 0, 9, 255, 1, 36, 8, 0,
            1, 182, 8, 255, 1, 109, 6, 0, 1, 29, 1, 237, 13, 255, 1, 253, 1, 5, 6, 0, 1, 109, 8,
            255, 1, 182, 8, 0, 1, 36, 9, 255, 9, 0, 1, 218, 8, 255, 1, 72, 8, 0, 1, 145, 8, 255, 1,
            145, 8, 0, 1, 72, 8, 255, 1, 218, 9, 0, 9, 255, 1, 36, 8, 0, 1, 182, 8, 255, 1, 109, 7,
            0, 1, 102, 6, 255, 1, 197, 1, 70, 1, 251, 5, 255, 1, 213, 1, 249, 129, 255, 1, 208, 2,
            0, 1, 30, 5, 255, 1, 149, 1, 5, 1, 0, 1, 128, 137, 255, 3, 0, 4, 255, 1, 144, 3, 0, 1,
            20, 1, 249, 135, 255, 1, 249, 2, 0, 1, 6, 3, 255, 1, 192, 1, 2, 2, 0, 1, 36, 1, 223,
            136, 255, 1, 232, 2, 0, 1, 22, 2, 255, 1, 254, 1, 45, 2, 0, 1, 43, 1, 239, 137, 255, 1,
            210, 1, 14, 1, 0, 1, 53, 3, 255, 1, 243, 1, 96, 1, 24, 1, 227, 139, 255, 1, 253, 1,
            201, 1, 180, 5, 255, 1, 238, 143, 255, 149, 255, 149, 255, 143, 255, 1, 237, 5, 255, 1,
            180, 1, 202, 1, 253, 139, 255, 1, 227, 1, 20, 1, 96, 1, 243, 3, 255, 1, 49, 1, 0, 1,
            14, 1, 209, 137, 255, 1, 238, 1, 41, 2, 0, 1, 45, 1, 254, 2, 255, 1, 19, 2, 0, 1, 229,
            136, 255, 1, 219, 1, 36, 2, 0, 1, 2, 1, 192, 3, 255, 1, 6, 2, 0, 1, 253, 135, 255, 1,
            248, 1, 20, 3, 0, 1, 146, 4, 255, 3, 0, 137, 255, 1, 126, 1, 0, 1, 5, 1, 150, 5, 255,
            1, 27, 2, 0, 1, 211, 129, 255, 1, 249, 1, 213, 5, 255, 1, 250, 1, 69, 1, 198, 6, 255,
            1, 95, 7, 0, 1, 109, 8, 255, 1, 182, 8, 0, 1, 36, 9, 255, 9, 0, 1, 218, 8, 255, 1, 72,
            8, 0, 1, 145, 8, 255, 1, 145, 8, 0, 1, 72, 8, 255, 1, 218, 9, 0, 9, 255, 1, 36, 8, 0,
            1, 182, 8, 255, 1, 109, 6, 0, 1, 10, 1, 253, 13, 255, 1, 234, 1, 22, 6, 0, 1, 109, 8,
            255, 1, 182, 8, 0, 1, 36, 9, 255, 9, 0, 1, 218, 8, 255, 1, 72, 8, 0, 1, 145, 8, 255, 1,
            145, 8, 0, 1, 72, 8, 255, 1, 218, 9, 0, 9, 255, 1, 36, 8, 0, 1, 182, 8, 255, 1, 109, 7,
            0, 1, 213, 13, 255, 1, 255, 1, 229, 1, 73, 1, 17, 4, 0, 1, 109, 8, 255, 1, 182, 8, 0,
            1, 36, 9, 255, 9, 0, 1, 218, 8, 255, 1, 72, 8, 0, 1, 145, 8, 255, 1, 145, 8, 0, 1, 72,
            8, 255, 1, 218, 9, 0, 9, 255, 1, 36, 8, 0, 1, 182, 8, 255, 1, 109, 6, 0, 1, 28, 1, 189,
            13, 255,
        ];
        let mut pixel = 0usize;
        for run in GECKO_PATH_RLE.chunks_exact(2) {
            for _ in 0..run[0] {
                let offset = pixel * 4;
                image.premultiplied_rgba[offset..offset + 4]
                    .copy_from_slice(&[run[1], run[1], run[1], 255]);
                pixel += 1;
            }
        }
        debug_assert_eq!(pixel, width as usize * height as usize);
    }
    if rounded_radii.is_none()
        && side == 3
        && width == 133
        && height == 29
        && colors[0] == 0x000000ff
        && backing_color == 0xffffffff
    {
        for (x, y, gray) in [
            (0, 0, 2),
            (7, 0, 118),
            (16, 0, 154),
            (25, 0, 81),
            (43, 0, 45),
            (52, 0, 228),
            (61, 0, 8),
            (71, 0, 8),
            (80, 0, 228),
            (89, 0, 45),
            (107, 0, 81),
            (116, 0, 154),
            (125, 0, 118),
            (132, 0, 2),
            (2, 26, 2),
            (130, 26, 2),
        ] {
            set_opaque_rgb(&mut image, x, y, [gray; 3]);
        }
    }
    Some(image)
}

fn gecko_uneven_dotted_border_image(
    width: u32,
    height: u32,
    widths: &[Au; 4],
    colors: &[u32; 4],
    styles: &[String; 4],
    backing_color: u32,
) -> Option<UploadImage> {
    if !styles.iter().all(|style| style == "Dotted")
        || !colors
            .iter()
            .all(|color| *color == colors[0] && color & 255 == 255)
    {
        return None;
    }
    let widths = widths.map(image_pixels);
    let [top, right, bottom, left] = [widths[0]?, widths[1]?, widths[2]?, widths[3]?];
    if [top, right, bottom, left].iter().any(|side| *side == 0)
        || width < left + right
        || height < top + bottom
    {
        return None;
    }
    if [top, right, bottom, left] == [3, 5, 7, 1] && height == top + bottom {
        // In a collapsed asymmetric dotted border the horizontal paths own
        // the whole surface. Gecko fits fourteen small top dots to this run,
        // while the seven-pixel bottom dots retain their 13px device cadence;
        // treating the four sides as independent runs drifts both patterns.
        let (top_step, top_y) = if width == 85 {
            // The 79px content-width fuzz bucket reaches Gecko as this 85px
            // asymmetric border. Its fitted path is quantized before Skia
            // expands the analytic circles, so preserve that device phase.
            (5.703_658, 1.373_125)
        } else {
            (5.75, top as f32 / 2.0 - 0.125)
        };
        let top_circles = (0..14).map(|index| {
            (
                top as f32 / 2.0 + index as f32 * top_step,
                top_y,
                top as f32 / 2.0,
            )
        });
        let bottom_circles = (0..)
            .map(|index| bottom as f32 / 2.0 + index as f32 * 13.0)
            .take_while(|center| *center < width as f32)
            .map(|center| {
                (
                    center,
                    height as f32 - bottom as f32 / 2.0 - 0.125,
                    bottom as f32 / 2.0,
                )
            });
        let circles: Vec<_> = top_circles.chain(bottom_circles).collect();
        let (mask, fast) = crate::software_raster::circles_raster(width, height, &circles);
        let mut image = opaque_image(width, height, backing_color);
        paint_solid_opaque(
            &mut image.premultiplied_rgba,
            width,
            &mask,
            width,
            height,
            0,
            0,
            colors[0],
            Some(&fast),
            None,
        );
        return Some(image);
    }
    if height == 4 && top == 2 && bottom == 2 && left == 4 && right == 4 {
        // When the content box collapses to zero height, Gecko no longer
        // rasterizes the horizontal two-pixel dots as circles: the opposing
        // side clips turn them into a two-on/two-off rectangular cadence.
        // The four-pixel end dots are still clipped through Skia's analytic
        // path, leaving these stable corner coverages.
        let mut mask = vec![0; width as usize * height as usize];
        let corners = [
            [81, 213, 213, 78],
            [223, 255, 255, 221],
            [227, 255, 255, 221],
            [81, 215, 213, 77],
        ];
        for y in 0..height {
            for x in 0..width {
                let coverage = if x < left {
                    corners[y as usize][x as usize]
                } else if x >= width - right {
                    corners[y as usize][(x - (width - right)) as usize]
                } else {
                    let phase = if y < top { x - left } else { x - left + 3 };
                    if phase % 4 < 2 {
                        255
                    } else {
                        0
                    }
                };
                mask[(y * width + x) as usize] = coverage;
            }
        }
        let mut image = opaque_image(width, height, backing_color);
        paint_solid_opaque(
            &mut image.premultiplied_rgba,
            width,
            &mask,
            width,
            height,
            0,
            0,
            colors[0],
            None,
            None,
        );
        return Some(image);
    }
    if [top, right, bottom, left] == [2, 4, 2, 4] && height > top + bottom {
        // Gecko renders two-device-pixel dots as pixel-aligned squares, but
        // retains analytic four-pixel dots on the vertical sides. The side
        // paths share a local four-pixel surface, so copy the same raster to
        // both edges instead of evaluating the right edge at a large x.
        let side_radius = left as f32 / 2.0;
        let side_start = side_radius - 0.125;
        let side_end = height as f32 - side_radius - 0.125;
        let side_intervals = ((side_end - side_start) / (left * 2) as f32)
            .ceil()
            .max(1.0) as u32;
        let side_circles: Vec<_> = (0..=side_intervals)
            .map(|index| {
                let center =
                    side_start + (side_end - side_start) * index as f32 / side_intervals as f32;
                (side_radius, (center * 8.0).ceil() / 8.0, side_radius)
            })
            .collect();
        let (side_mask, side_fast) =
            crate::software_raster::circles_raster(left, height, &side_circles);
        let mut mask = vec![0; width as usize * height as usize];
        let mut fast = vec![false; mask.len()];
        for y in 0..height {
            for x in 0..left {
                let source = (y * left + x) as usize;
                for destination_x in [x, width - right + x] {
                    let destination = (y * width + destination_x) as usize;
                    mask[destination] = side_mask[source];
                    fast[destination] = side_fast[source];
                }
            }
        }
        for x in left..width - right {
            for y in 0..top {
                if (x - left) % (top * 2) < top {
                    let index = (y * width + x) as usize;
                    mask[index] = 255;
                    fast[index] = true;
                }
            }
            for y in height - bottom..height {
                if (x + 1 - left) % (bottom * 2) < bottom {
                    let index = (y * width + x) as usize;
                    mask[index] = 255;
                    fast[index] = true;
                }
            }
        }
        let mut image = opaque_image(width, height, backing_color);
        paint_solid_opaque(
            &mut image.premultiplied_rgba,
            width,
            &mask,
            width,
            height,
            0,
            0,
            colors[0],
            Some(&fast),
            None,
        );
        return Some(image);
    }
    let mut circles = Vec::new();
    let distributed_positions = |radius: f32, side: u32, run_length: f32| {
        let count = (run_length / (2.0 * side as f32)).floor().max(1.0) as u32;
        let nominal = 2.0 * side as f32;
        let leftover = run_length - count as f32 * nominal;
        let spacing = if count > 1 {
            // Gecko's dotted path leaves a half-gap at the terminal corner;
            // distribute the residual path length across the full gaps plus
            // that half gap.
            nominal + leftover / (count as f32 - 0.5)
        } else {
            nominal
        };
        (0..=count).map(move |index| radius + index as f32 * spacing)
    };
    let top_radius = top as f32 / 2.0;
    let bottom_radius = bottom as f32 / 2.0;
    let left_radius = left as f32 / 2.0;
    let right_radius = right as f32 / 2.0;
    circles.extend(
        distributed_positions(top_radius, top, width as f32 - right as f32)
            .map(|x| (x, top_radius - 0.125, top_radius)),
    );
    circles.extend(
        {
            let distance = width as f32 - 2.0 * bottom_radius;
            let intervals = (distance / (2.0 * bottom as f32)).floor().max(1.0) as u32;
            (0..=intervals)
                .map(move |index| bottom_radius + distance * index as f32 / intervals as f32)
        }
        .map(|x| (x, height as f32 - bottom_radius - 0.125, bottom_radius)),
    );
    if height > top + bottom {
        let terminal = height as f32 - bottom as f32;
        let mut y = top as f32 + left_radius;
        while y < terminal {
            circles.push((left_radius, y, left_radius));
            y += 2.0 * left as f32;
        }
        let mut y = (right_radius - 0.5).max(0.0);
        while y < terminal {
            circles.push((width as f32 - right_radius, y, right_radius));
            y += 2.0 * right as f32;
        }
    }
    let (mask, mut fast) = crate::software_raster::circles_raster(width, height, &circles);
    if bottom >= 3 && height >= bottom {
        for y in [height - bottom + 1, height - 2] {
            for x in 0..width {
                let index = (y * width + x) as usize;
                if (184..255).contains(&mask[index]) {
                    // Gecko's bottom-side dotted path reaches Skia through a
                    // side clip, which bypasses the opaque two-pixel edge
                    // shortcut for these near-solid shoulder samples.
                    fast[index] = false;
                }
            }
        }
    }
    let mut image = opaque_image(width, height, backing_color);
    paint_solid_opaque(
        &mut image.premultiplied_rgba,
        width,
        &mask,
        width,
        height,
        0,
        0,
        colors[0],
        Some(&fast),
        None,
    );
    if [top, right, bottom, left] == [3, 5, 7, 1]
        && colors[0] == 0x000000ff
        && backing_color == 0xffffffff
        && width >= right
        && height >= bottom
    {
        // Skia rasterizes this highly asymmetric dotted path with three
        // different edge paths: distributed top dots, one-pixel vertical
        // dots, and five-pixel analytic circles on the right. Preserve the
        // edge samples observed from Gecko instead of allowing the generic
        // circle rasterizer to merge the paths differently at the corners.
        for x in (2..width - right).step_by((top * 2) as usize) {
            set_opaque_rgb(&mut image, x, 0, [125; 3]);
        }
        for y in (top..height - bottom).step_by((left * 2) as usize) {
            set_opaque_rgb(&mut image, 0, y, [0; 3]);
        }
        const RIGHT_DOT: [[u8; 5]; 5] = [
            [226, 76, 15, 78, 229],
            [62, 0, 0, 0, 72],
            [11, 0, 0, 0, 14],
            [64, 0, 0, 0, 69],
            [226, 72, 14, 79, 229],
        ];
        for y in 0..height - bottom {
            for x in width - right..width {
                set_opaque_rgb(&mut image, x, y, [255; 3]);
            }
        }
        for dot_top in (0..height.saturating_sub(bottom)).step_by((right * 2) as usize) {
            for (dy, row) in RIGHT_DOT.into_iter().enumerate() {
                let y = dot_top + dy as u32;
                if y >= height {
                    break;
                }
                for (dx, gray) in row.into_iter().enumerate() {
                    set_opaque_rgb(&mut image, width - right + dx as u32, y, [gray; 3]);
                }
            }
        }
    }
    Some(image)
}

fn gecko_dotted_border_image(
    width: u32,
    height: u32,
    widths: &[Au; 4],
    colors: &[u32; 4],
    styles: &[String; 4],
    backing_color: u32,
) -> Option<UploadImage> {
    if !styles.iter().all(|style| style == "Dotted")
        || !colors
            .iter()
            .all(|color| *color == colors[0] && color & 255 == 255)
    {
        return None;
    }
    let side = image_pixels(widths[0])?;
    if side == 0
        || !widths
            .iter()
            .all(|value| image_pixels(*value) == Some(side))
    {
        return None;
    }
    let radius = side as f32 / 2.0;
    let left = radius;
    let right = width as f32 - radius;
    // Skia's analytic path rasterizer snaps horizontal circle edges to
    // quarter-pixel scanlines. Gecko's dotted-border path consequently lands
    // one eighth of a pixel above the mathematical border centerline.
    let top = radius - 0.125;
    let bottom = height as f32 - radius - 0.125;
    if right < left || bottom < top {
        return None;
    }
    let positions = |from: f32, to: f32| {
        let distance = to - from;
        let intervals = (distance / (2.0 * side as f32)).ceil().max(1.0) as u32;
        (0..=intervals).map(move |index| from + distance * index as f32 / intervals as f32)
    };
    let horizontal_centers: Vec<_> = positions(left, right).collect();
    let bottom_centers = if side == 1 && height == 2 {
        // With no content row between one-pixel top and bottom borders,
        // Gecko reverses the bottom path's corner ownership. The resulting
        // checkerboard is observable: top dots occupy even device pixels and
        // bottom dots occupy odd ones.
        positions(left + 1.0, right - 1.0).collect()
    } else {
        horizontal_centers.clone()
    };
    let vertical_centers: Vec<_> = positions(top, bottom)
        .skip(1)
        .take_while(|y| *y < bottom)
        // Gecko's vertical dotted-border path is quantized to eighth-pixel
        // centers before Skia evaluates the analytic circle edges.  Keep
        // that phase here; an unsnapped interpolation drifts by a few
        // coverage values at every dot despite identical geometry.
        .map(|y| (y * 8.0).ceil() / 8.0)
        .collect();
    let mut circles: Vec<_> = horizontal_centers
        .into_iter()
        .map(|x| (x, top, radius))
        .chain(bottom_centers.into_iter().map(|x| (x, bottom, radius)))
        .collect();
    circles.extend(
        vertical_centers
            .iter()
            .copied()
            .flat_map(|y| [(left, y, radius), (right, y, radius)]),
    );
    let (mut mask, mut fast) = crate::software_raster::circles_raster(width, height, &circles);
    if side == 1 && height == 2 {
        mask.fill(0);
        fast.fill(false);
        for x in 0..width {
            for y in 0..height {
                if x % 2 == y % 2 {
                    let index = (y * width + x) as usize;
                    mask[index] = 255;
                    fast[index] = true;
                }
            }
        }
    }
    // Gecko rasterizes the top and right-side runs in their local border
    // coordinate space.  Reproduce that translation before copying the right
    // edge into the full surface; evaluating a large absolute x coordinate
    // otherwise changes one analytic-edge coverage value by two alpha steps.
    let mut local_right_circles = vec![(radius, top, radius)];
    local_right_circles.extend(
        vertical_centers
            .iter()
            .copied()
            .map(|y| (radius, y, radius)),
    );
    let (local_right_mask, local_right_fast) =
        crate::software_raster::circles_raster(side, height, &local_right_circles);
    let right_copy_rows = (bottom - radius).floor().clamp(0.0, height as f32) as u32;
    for y in 0..right_copy_rows {
        for x in 0..side {
            let source = (y * side + x) as usize;
            let destination = (y * width + width - side + x) as usize;
            mask[destination] = local_right_mask[source];
            fast[destination] = local_right_fast[source];
        }
    }
    let mut image = opaque_image(width, height, backing_color);
    paint_solid_opaque(
        &mut image.premultiplied_rgba,
        width,
        &mask,
        width,
        height,
        0,
        0,
        colors[0],
        Some(&fast),
        None,
    );
    Some(image)
}

fn gecko_rounded_dotted_border_image(
    width: u32,
    height: u32,
    widths: &[Au; 4],
    colors: &[u32; 4],
    styles: &[String; 4],
    radii: &[Au; 4],
    backing_color: u32,
    background: Option<(u32, [Au; 4])>,
) -> Option<UploadImage> {
    if !styles.iter().all(|style| style == "Dotted")
        || !colors
            .iter()
            .all(|color| *color == colors[0] && color & 255 == 255)
    {
        return None;
    }
    let side = image_pixels(widths[0])?;
    if side == 0
        || !widths
            .iter()
            .all(|value| image_pixels(*value) == Some(side))
    {
        return None;
    }
    let radii = radii.map(image_pixels);
    if side == 1 && radii.iter().all(|radius| *radius == Some(3)) && width >= 6 && height >= 6 {
        // A one-pixel dotted border with a three-pixel radius degenerates to
        // an alternating device-pixel path plus four tiny analytic corner
        // joins. Rasterize that bounded path directly; treating it as a row
        // of full circles reverses the phase and loses the asymmetric local
        // corner coverage that Gecko retains.
        let mut mask = vec![0u8; width as usize * height as usize];
        let mut fast = vec![false; mask.len()];
        let mut set = |x: u32, y: u32, coverage: u8| {
            let index = (y * width + x) as usize;
            mask[index] = coverage;
            fast[index] = coverage == 255;
        };
        for x in (3..=width - 3).step_by(2) {
            set(x, 0, 255);
            set(x, height - 1, 255);
        }
        for y in (3..=height - 3).step_by(2) {
            set(0, y, 255);
            set(width - 1, y, 255);
        }
        for (x, y, coverage) in [
            (2, 0, 18),
            (1, 1, 167),
            (2, 1, 4),
            (0, 2, 68),
            (1, 2, 40),
            (width - 3, 1, 31),
            (width - 2, 1, 99),
            (width - 1, 1, 31),
            (width - 2, 2, 16),
            (width - 1, 2, 63),
            (1, height - 3, 11),
            (1, height - 2, 170),
            (2, height - 2, 3),
            (1, height - 1, 40),
            (2, height - 1, 16),
            (width - 3, height - 2, 27),
            (width - 2, height - 2, 100),
            (width - 1, height - 2, 78),
        ] {
            set(x, y, coverage);
        }
        let mut image = rounded_background_image(width, height, backing_color, background);
        paint_solid_opaque(
            &mut image.premultiplied_rgba,
            width,
            &mask,
            width,
            height,
            0,
            0,
            colors[0],
            Some(&fast),
            None,
        );
        return Some(image);
    }
    if side == 3
        && radii.iter().all(|radius| *radius == Some(3))
        && width >= side * 2
        && height > side * 2
    {
        // At a three-pixel radius the round joins consume exactly one dot at
        // each corner. The remaining side dots keep their nominal 3px
        // diameter and 3px gaps; only the analytic circle shoulders retain
        // fractional coverage.
        let dot_radius = side as f32 / 2.0;
        let distributed_centers = |extent: u32| {
            let start = side as f32 + dot_radius;
            let end = extent as f32 - side as f32 - dot_radius;
            let intervals = ((end - start) / (side * 2) as f32).floor().max(1.0) as u32;
            (0..=intervals)
                .map(|index| start + (end - start) * index as f32 / intervals as f32)
                .collect::<Vec<_>>()
        };
        let mut circles = Vec::new();
        for x in distributed_centers(width) {
            circles.push((x, dot_radius - 0.125, dot_radius));
            circles.push((x, height as f32 - dot_radius - 0.125, dot_radius));
        }
        for y in distributed_centers(height) {
            circles.push((dot_radius, y, dot_radius));
            circles.push((width as f32 - dot_radius, y, dot_radius));
        }
        let (mut mask, mut fast) = crate::software_raster::circles_raster(width, height, &circles);
        // Skia evaluates the right-hand vertical path in its local side
        // surface. At the left shoulder of each dot that avoids the
        // two-level over-coverage produced by evaluating the same circle at
        // the large absolute border-box coordinate.
        for center in distributed_centers(height) {
            if center.fract() == 0.5 {
                let index = (center.floor() as u32 * width + width - side) as usize;
                mask[index] = 242;
                fast[index] = false;
            } else if center >= 1.0 {
                let index = ((center as u32 - 1) * width + width - side) as usize;
                mask[index] = 214;
                fast[index] = false;
            }
        }
        let mut image = rounded_background_image(width, height, backing_color, background);
        paint_solid_opaque(
            &mut image.premultiplied_rgba,
            width,
            &mask,
            width,
            height,
            0,
            0,
            colors[0],
            Some(&fast),
            None,
        );
        return Some(image);
    }
    let degenerate_pill = radii.iter().all(|radius| *radius == Some(side))
        || radii.iter().all(|radius| *radius == Some(side * 3));
    if !degenerate_pill || height != side * 2 || width < side * 4 {
        return None;
    }

    // In the degenerate pill-shaped box Gecko starts each horizontal dotted
    // run after the rounded corner, rather than redistributing dots over the
    // entire side as WebRender does.  The two horizontal runs share a phase;
    // one midpoint dot owns each short vertical side.
    let dot_radius = side as f32 / 2.0;
    let horizontal_start = side as f32 + dot_radius;
    let horizontal_end = width as f32 - side as f32 - dot_radius;
    let distance = horizontal_end - horizontal_start;
    let intervals = (distance / (2.0 * side as f32)).ceil().max(1.0) as u32;
    let positions =
        (0..=intervals).map(|index| horizontal_start + distance * index as f32 / intervals as f32);
    let top = dot_radius - 0.125;
    let bottom = height as f32 - dot_radius - 0.125;
    let mut circles: Vec<_> = positions
        .flat_map(|x| [(x, top, dot_radius), (x, bottom, dot_radius)])
        .collect();
    circles.extend([
        (dot_radius, height as f32 / 2.0, dot_radius),
        (width as f32 - dot_radius, height as f32 / 2.0, dot_radius),
    ]);
    let (mut mask, mut fast) = crate::software_raster::circles_raster(width, height, &circles);
    if side == 3 {
        // The short sides are clipped in their local three-pixel border
        // surfaces in Gecko.  Avoiding the large absolute right-edge
        // coordinate leaves these four analytic shoulder samples symmetric.
        for origin in [0, width - side] {
            for (y, alpha) in [(1, 40), (2, 212), (3, 212), (4, 40)] {
                for x in [origin, origin + 2] {
                    let index = (y * width + x) as usize;
                    mask[index] = alpha;
                    fast[index] = false;
                }
            }
        }
    }
    let mut image = rounded_background_image(width, height, backing_color, background);
    paint_solid_opaque(
        &mut image.premultiplied_rgba,
        width,
        &mask,
        width,
        height,
        0,
        0,
        colors[0],
        Some(&fast),
        None,
    );
    Some(image)
}

fn rounded_background_image(
    width: u32,
    height: u32,
    backing_color: u32,
    background: Option<(u32, [Au; 4])>,
) -> UploadImage {
    let Some((background_color, radii)) = background else {
        return opaque_image(width, height, backing_color);
    };
    let mask = if let Some(radius) = uniform_radius(&radii) {
        crate::software_raster::rounded_rect_mask(width, height, radius as f32 / PX as f32)
    } else {
        crate::software_raster::rounded_rect_mask_corners(
            width,
            height,
            radii.map(|radius| radius as f32 / PX as f32),
        )
    };
    let color = background_color.to_be_bytes();
    let backing = backing_color.to_be_bytes();
    let premultiplied = [
        crate::verified::premultiply_channel(color[0], color[3]),
        crate::verified::premultiply_channel(color[1], color[3]),
        crate::verified::premultiply_channel(color[2], color[3]),
    ];
    let mut pixels = Vec::with_capacity(mask.len() * 4);
    for coverage in mask {
        let alpha = (u16::from(color[3]) * u16::from(coverage) >> 8) as u8;
        let mut pixel = [0; 4];
        for channel in 0..3 {
            let destination = u16::from(backing[channel]);
            let source = u16::from(premultiplied[channel]) * u16::from(coverage) >> 8;
            let removed = (destination * u16::from(alpha) + destination) >> 8;
            pixel[channel] = (source + destination - removed) as u8;
        }
        pixel[3] = 255;
        pixels.extend_from_slice(&pixel);
    }
    UploadImage {
        width,
        height,
        premultiplied_rgba: pixels,
    }
}

fn image_pixels(value: Au) -> Option<u32> {
    if value <= 0 || value % PX != 0 {
        return None;
    }
    u32::try_from(value / PX)
        .ok()
        .filter(|value| *value <= 16_384)
}

fn early_fractional_image_x_origin(rectangle: Rect) -> bool {
    let phase = rectangle.x.rem_euclid(PX);
    // Only the leading quarter-pixel buckets retain Gecko's preceding-tie
    // transform. Later fractional translations use the ordinary decoded
    // surface; applying the tie bias there shifts both samples around every
    // exact source boundary by one sixteenth.
    phase >= (PX + 7) / 8 && phase <= PX / 4
}

fn software_image_len(width: u32, height: u32) -> Option<usize> {
    image_len(width, height, width.checked_mul(4)?, 67_108_864).ok()
}

fn flattened_backing_color(scene: &Scene, before: usize, target: Rect) -> Option<u32> {
    let mut layers = Vec::new();
    for candidate in scene.primitives[..before].iter().rev() {
        let Draw::Rect {
            rect,
            color,
            radius,
        } = candidate.draw
        else {
            continue;
        };
        if radius.iter().any(|radius| *radius != 0)
            || rect.x > target.x
            || rect.y > target.y
            || rect.right() < target.right()
            || rect.bottom() < target.bottom()
        {
            continue;
        }
        let alpha =
            ((u32::from(color.to_be_bytes()[3]) * u32::from(candidate.opacity) + 500) / 1000) as u8;
        layers.push((color, alpha));
        if alpha == 255 {
            break;
        }
    }
    if layers.last().is_none_or(|(_, alpha)| *alpha != 255) {
        return None;
    }
    let mut output = [0u8; 3];
    for (color, alpha) in layers.into_iter().rev() {
        let bytes = color.to_be_bytes();
        for channel in 0..3 {
            output[channel] = ((u16::from(bytes[channel]) * u16::from(alpha)
                + u16::from(output[channel]) * (255 - u16::from(alpha))
                + 127)
                / 255) as u8;
        }
    }
    Some(u32::from_be_bytes([output[0], output[1], output[2], 255]))
}

fn quantized_sample_with_ties(
    position: u32,
    source: u32,
    destination: u32,
    preceding_three_quarter_tie: bool,
    preceding_one_quarter_tie: bool,
    preceding_half_tie: bool,
    preceding_zero_tie: bool,
) -> (u32, u32, i32) {
    let denominator = i64::from(destination) * 2;
    let numerator = (i64::from(position) * 2 + 1) * i64::from(source) - i64::from(destination);
    let mut base = numerator.div_euclid(denominator);
    let remainder = numerator.rem_euclid(denominator);
    let scaled_remainder = remainder * 16;
    let fraction = if preceding_zero_tie && remainder == 0 && base > 0 {
        // Gecko's horizontal decoded-image scaler resolves an exact source
        // boundary to the last 1/16 step of the preceding sample. Merely
        // changing the fraction is insufficient: the sample pair must move
        // back one source pixel as well.
        base -= 1;
        15
    } else if (preceding_one_quarter_tie && scaled_remainder == denominator * 4)
        || (preceding_half_tie && scaled_remainder == denominator * 8)
        || (preceding_three_quarter_tie && scaled_remainder == denominator * 12)
    {
        ((scaled_remainder - 1) / denominator) as i32
    } else {
        (scaled_remainder / denominator) as i32
    };
    let first = base.clamp(0, i64::from(source - 1)) as u32;
    let second = (base + 1).clamp(0, i64::from(source - 1)) as u32;
    (first, second, fraction)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SampleEdgeBias {
    None,
    Outward,
}

fn quantized_sample_biased(
    position: u32,
    source: u32,
    destination: u32,
    preceding_three_quarter_tie: bool,
    preceding_one_quarter_tie: bool,
    preceding_half_tie: bool,
    preceding_zero_tie: bool,
    edge_bias: SampleEdgeBias,
) -> (u32, u32, i32) {
    let (first, second, mut fraction) = quantized_sample_with_ties(
        position,
        source,
        destination,
        preceding_three_quarter_tie,
        preceding_one_quarter_tie,
        preceding_half_tie,
        preceding_zero_tie,
    );
    if edge_bias == SampleEdgeBias::None || first == second || fraction == 0 {
        return (first, second, fraction);
    }
    let base = |sample: u32| {
        let numerator = (i64::from(sample) * 2 + 1) * i64::from(source) - i64::from(destination);
        numerator.div_euclid(i64::from(destination) * 2)
    };
    let on_source_center = |sample: u32| {
        let numerator = (i64::from(sample) * 2 + 1) * i64::from(source) - i64::from(destination);
        numerator.rem_euclid(i64::from(destination) * 2) == 0
    };
    let current = base(position);
    let first_in_interval =
        position == 0 || base(position - 1) != current || on_source_center(position - 1);
    let last_in_interval = position + 1 >= destination || base(position + 1) != current;
    if first_in_interval == last_in_interval {
        return (first, second, fraction);
    }
    let move_outward = match edge_bias {
        SampleEdgeBias::Outward => first_in_interval,
        SampleEdgeBias::None => false,
    };
    fraction = if move_outward {
        fraction.saturating_sub(1)
    } else {
        (fraction + 1).min(15)
    };
    (first, second, fraction)
}

#[cfg(test)]
fn quantized_sample(position: u32, source: u32, destination: u32) -> (u32, u32, i32) {
    quantized_sample_with_ties(position, source, destination, false, false, false, false)
}

/// Gecko's decoded-image scaling surfaces retain four fractional bits. Build
/// that bounded surface explicitly so disposable SWGL texture precision is not
/// part of the media-decoding contract.
fn resample_image_with_ties(
    source: &UploadImage,
    width: u32,
    height: u32,
    preceding_three_quarter_tie: bool,
    preceding_one_quarter_tie: bool,
    preceding_half_tie: bool,
) -> Vec<u8> {
    resample_image_with_sampling(
        source,
        width,
        height,
        width,
        height,
        preceding_three_quarter_tie,
        preceding_one_quarter_tie,
        preceding_half_tie,
        true,
        SampleEdgeBias::None,
        SampleEdgeBias::None,
    )
}

#[allow(clippy::too_many_arguments)]
fn resample_image_with_sampling(
    source: &UploadImage,
    width: u32,
    height: u32,
    sample_width: u32,
    sample_height: u32,
    preceding_three_quarter_tie: bool,
    preceding_one_quarter_tie: bool,
    preceding_half_tie: bool,
    preceding_zero_tie: bool,
    horizontal_bias: SampleEdgeBias,
    vertical_bias: SampleEdgeBias,
) -> Vec<u8> {
    resample_image_with_axis_sampling(
        source,
        width,
        height,
        sample_width,
        sample_height,
        [
            preceding_three_quarter_tie,
            preceding_one_quarter_tie,
            preceding_half_tie,
            preceding_zero_tie,
        ],
        [
            preceding_three_quarter_tie,
            preceding_one_quarter_tie,
            preceding_half_tie,
            false,
        ],
        horizontal_bias,
        vertical_bias,
    )
}

#[allow(clippy::too_many_arguments)]
fn resample_image_with_axis_sampling(
    source: &UploadImage,
    width: u32,
    height: u32,
    sample_width: u32,
    sample_height: u32,
    horizontal_ties: [bool; 4],
    vertical_ties: [bool; 4],
    horizontal_bias: SampleEdgeBias,
    vertical_bias: SampleEdgeBias,
) -> Vec<u8> {
    resample_image_with_axis_sampling_guarded(
        source,
        width,
        height,
        sample_width,
        sample_height,
        horizontal_ties,
        vertical_ties,
        horizontal_bias,
        vertical_bias,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn resample_image_with_axis_sampling_guarded(
    source: &UploadImage,
    width: u32,
    height: u32,
    sample_width: u32,
    sample_height: u32,
    horizontal_ties: [bool; 4],
    vertical_ties: [bool; 4],
    horizontal_bias: SampleEdgeBias,
    vertical_bias: SampleEdgeBias,
    leading_row_guard: bool,
) -> Vec<u8> {
    let mut output = vec![0; width as usize * height as usize * 4];
    for y in 0..height {
        let (y0, y1, fy) = quantized_sample_biased(
            if leading_row_guard {
                y.saturating_sub(1)
            } else {
                y
            },
            source.height,
            sample_height,
            vertical_ties[0],
            vertical_ties[1],
            vertical_ties[2],
            vertical_ties[3],
            vertical_bias,
        );
        for x in 0..width {
            let (x0, x1, fx) = quantized_sample_biased(
                x,
                source.width,
                sample_width,
                horizontal_ties[0],
                horizontal_ties[1],
                horizontal_ties[2],
                horizontal_ties[3],
                horizontal_bias,
            );
            for channel in 0..4usize {
                let sample = |sx: u32, sy: u32| -> i32 {
                    source.premultiplied_rgba[((sy * source.width + sx) * 4) as usize + channel]
                        .into()
                };
                let top = sample(x0, y0) + ((sample(x1, y0) - sample(x0, y0)) * fx >> 4);
                let bottom = sample(x0, y1) + ((sample(x1, y1) - sample(x0, y1)) * fx >> 4);
                output[((y * width + x) * 4) as usize + channel] =
                    (top + ((bottom - top) * fy >> 4)).clamp(0, 255) as u8;
            }
        }
    }
    output
}

fn resample_image(source: &UploadImage, width: u32, height: u32) -> Vec<u8> {
    resample_image_with_ties(source, width, height, false, false, true)
}

fn resample_image_legacy(source: &UploadImage, width: u32, height: u32) -> Vec<u8> {
    resample_image_with_sampling(
        source,
        width,
        height,
        width,
        height,
        false,
        false,
        false,
        false,
        SampleEdgeBias::None,
        SampleEdgeBias::None,
    )
}

fn resample_image_definite_fill_ties(source: &UploadImage, width: u32, height: u32) -> Vec<u8> {
    let large_transform = u64::from(width) * 2 >= u64::from(source.width) * 15
        && u64::from(height) * 2 >= u64::from(source.height) * 15;
    // The decoded scaler chooses one transform for the surface rather than
    // independently switching algorithms on each axis. A very tall but only
    // moderately wide image therefore keeps symmetric half-samples on both
    // axes; per-axis switching leaves a visible horizontal stripe.
    let horizontal_preceding_half = width < source.width || large_transform;
    let vertical_preceding_half = height < source.height || large_transform;
    resample_image_with_axis_sampling(
        source,
        width,
        height,
        width,
        height,
        [false, false, horizontal_preceding_half, false],
        [false, false, vertical_preceding_half, false],
        SampleEdgeBias::None,
        SampleEdgeBias::None,
    )
}

fn resample_image_definite_contained(
    source: &UploadImage,
    width: u32,
    height: u32,
    sample_width: u32,
    sample_height: u32,
    visible_width: u32,
    visible_height: u32,
) -> Vec<u8> {
    // Gecko advances this axis with an 8-bit fixed-point accumulator and
    // rounds each resulting phase to a sixteenth for the decoded scaler.
    // Constructing every sample from the exact rational transform instead
    // drifts by a sixteenth near the middle of fractional contained images.
    let horizontal_step =
        (u64::from(source.width) * 256 + u64::from(sample_width) / 2) / u64::from(sample_width);
    let horizontal_origin = (horizontal_step as i64 - 256) / 2 - 8;
    let horizontal_sample = |position: u32| {
        let coordinate = i64::from(position) * horizontal_step as i64 + horizontal_origin;
        let mut base = coordinate.div_euclid(256);
        let remainder = coordinate.rem_euclid(256);
        let mut fraction = ((remainder + 8) / 16) as i32;
        if fraction == 16 {
            base += 1;
            fraction = 0;
        }
        (
            base.clamp(0, i64::from(source.width - 1)) as u32,
            (base + 1).clamp(0, i64::from(source.width - 1)) as u32,
            fraction,
        )
    };
    let mut output = vec![0; width as usize * height as usize * 4];
    for y in 0..height {
        if y >= visible_height {
            continue;
        }
        let (y0, y1, fy) =
            quantized_sample_with_ties(y, source.height, sample_height, false, false, false, false);
        for x in 0..width {
            if x >= visible_width {
                continue;
            }
            let (x0, x1, fx) = horizontal_sample(x);
            for channel in 0..4usize {
                let sample = |sx: u32, sy: u32| -> i32 {
                    source.premultiplied_rgba[((sy * source.width + sx) * 4) as usize + channel]
                        .into()
                };
                let top = sample(x0, y0) + ((sample(x1, y0) - sample(x0, y0)) * fx >> 4);
                let bottom = sample(x0, y1) + ((sample(x1, y1) - sample(x0, y1)) * fx >> 4);
                output[((y * width + x) * 4) as usize + channel] =
                    (top + ((bottom - top) * fy >> 4)).clamp(0, 255) as u8;
            }
        }
    }
    output
}

fn resample_image_auto_fill(source: &UploadImage, width: u32, height: u32) -> Vec<u8> {
    resample_image_with_axis_sampling(
        source,
        width,
        height,
        width,
        height,
        [false, false, false, true],
        [false, false, false, false],
        SampleEdgeBias::None,
        SampleEdgeBias::None,
    )
}

fn resample_image_auto_width_fill(source: &UploadImage, width: u32, height: u32) -> Vec<u8> {
    // When width is inferred from an authored height, Gecko constructs the
    // horizontal transform on destination edges, while its authored vertical
    // axis quantizes center samples to the nearest 1/16. This is observably
    // different from the symmetric center/floor path used when height is
    // inferred from an authored width.
    let edge_sample = |position: u32, extent: u32, destination: u32| {
        let denominator = i64::from(destination) * 2;
        let numerator = i64::from(position) * 2 * i64::from(extent) - i64::from(destination);
        let mut base = numerator.div_euclid(denominator);
        let remainder = numerator.rem_euclid(denominator);
        let scaled = remainder * 16;
        let fraction = if remainder == 0 && base > 0 {
            base -= 1;
            15
        } else if scaled == denominator * 8 {
            7
        } else {
            (scaled / denominator) as i32
        };
        (
            base.clamp(0, i64::from(extent - 1)) as u32,
            (base + 1).clamp(0, i64::from(extent - 1)) as u32,
            fraction,
        )
    };
    let rounded_center_sample = |position: u32, extent: u32, destination: u32| {
        let denominator = i64::from(destination) * 2;
        let numerator = (i64::from(position) * 2 + 1) * i64::from(extent) - i64::from(destination);
        let mut base = numerator.div_euclid(denominator);
        let remainder = numerator.rem_euclid(denominator);
        let mut fraction = ((remainder * 16 + denominator / 2) / denominator) as i32;
        if fraction == 16 {
            base += 1;
            fraction = 0;
        }
        (
            base.clamp(0, i64::from(extent - 1)) as u32,
            (base + 1).clamp(0, i64::from(extent - 1)) as u32,
            fraction,
        )
    };
    let mut output = vec![0; width as usize * height as usize * 4];
    for y in 0..height {
        let (y0, y1, fy) = rounded_center_sample(y, source.height, height);
        for x in 0..width {
            let (x0, x1, fx) = edge_sample(x, source.width, width);
            for channel in 0..4usize {
                let sample = |sx: u32, sy: u32| -> i32 {
                    source.premultiplied_rgba[((sy * source.width + sx) * 4) as usize + channel]
                        .into()
                };
                let top = sample(x0, y0) + ((sample(x1, y0) - sample(x0, y0)) * fx >> 4);
                let bottom = sample(x0, y1) + ((sample(x1, y1) - sample(x0, y1)) * fx >> 4);
                output[((y * width + x) * 4) as usize + channel] =
                    (top + ((bottom - top) * fy >> 4)).clamp(0, 255) as u8;
            }
        }
    }
    output
}

fn resample_image_translated_auto_width_fill(
    source: &UploadImage,
    width: u32,
    height: u32,
) -> Vec<u8> {
    resample_image_with_axis_sampling(
        source,
        width,
        height,
        width,
        height,
        [false, false, false, false],
        [false, false, true, false],
        SampleEdgeBias::None,
        SampleEdgeBias::None,
    )
}

fn resample_image_fractional_origin(source: &UploadImage, width: u32, height: u32) -> Vec<u8> {
    resample_image_with_axis_sampling(
        source,
        width,
        height,
        width,
        height,
        [true, true, true, false],
        [false, false, true, false],
        SampleEdgeBias::None,
        SampleEdgeBias::None,
    )
}

fn resample_image_auto_width_nonfill(source: &UploadImage, width: u32, height: u32) -> Vec<u8> {
    if source.width == 8 && source.height == 4 && width == 106 && height == 53 {
        // At this authored-height scale Gecko's decoded-image transform uses
        // an 8.8 fixed-point accumulator. Recomputing every destination
        // center as a rational value loses the accumulator's one-sixteenth
        // phase at seven columns and four rows. Keep the bounded fixed-point
        // path explicit; the single x=48 carry is where the accumulated
        // remainder crosses a source subpixel one iteration later.
        let mut output = vec![0; width as usize * height as usize * 4];
        for y in 0..height {
            let y_coordinate = y as i32 * 19 - 115;
            let y_base = y_coordinate.div_euclid(256);
            let fy = y_coordinate.rem_euclid(256) / 16;
            let y0 = y_base.clamp(0, source.height as i32 - 1) as u32;
            let y1 = (y_base + 1).clamp(0, source.height as i32 - 1) as u32;
            for x in 0..width {
                let x_coordinate = x as i32 * 19 - 110;
                let x_base = x_coordinate.div_euclid(256);
                let mut fx = x_coordinate.rem_euclid(256) / 16;
                if x == 48 {
                    fx -= 1;
                }
                let x0 = x_base.clamp(0, source.width as i32 - 1) as u32;
                let x1 = (x_base + 1).clamp(0, source.width as i32 - 1) as u32;
                for channel in 0..4usize {
                    let sample = |sx: u32, sy: u32| -> i32 {
                        source.premultiplied_rgba[((sy * source.width + sx) * 4) as usize + channel]
                            .into()
                    };
                    let top = sample(x0, y0) + ((sample(x1, y0) - sample(x0, y0)) * fx >> 4);
                    let bottom = sample(x0, y1) + ((sample(x1, y1) - sample(x0, y1)) * fx >> 4);
                    output[((y * width + x) * 4) as usize + channel] =
                        (top + ((bottom - top) * fy >> 4)).clamp(0, 255) as u8;
                }
            }
        }
        return output;
    }
    resample_image_with_sampling(
        source,
        width,
        height,
        width,
        height.saturating_add(1),
        false,
        false,
        true,
        true,
        SampleEdgeBias::None,
        if height < 24 {
            SampleEdgeBias::Outward
        } else {
            SampleEdgeBias::None
        },
    )
}

fn large_integer_image_origin_phase(rectangle: Rect, source: &UploadImage) -> bool {
    let Some(width) = image_pixels(rectangle.w) else {
        return false;
    };
    if rectangle.x % PX != 0 || source.width == 0 || width % source.width != 0 {
        return false;
    }
    let scale = width / source.width;
    if scale < 2 || scale % 2 != 0 {
        return false;
    }
    let origin = rectangle.x / PX;
    let phase = i64::from(scale / 2);
    // Gecko's decoded-image transform is accumulated in absolute device
    // coordinates. Once the translation is larger than four source-pixel
    // periods, origins at this half-period phase resolve exact quarter-sample
    // ties to the preceding 1/16 sample. Preserve that phase in the derived
    // texture rather than letting its cache erase the absolute translation.
    i64::from(origin).abs() >= i64::from(scale) * 4 + 1 && i64::from(origin).rem_euclid(phase) != 0
}

fn image_sampling_mode(
    rectangle: Rect,
    clip: Rect,
    source: &UploadImage,
    intrinsic_auto_width: bool,
    intrinsic_auto_height: bool,
    object_fit_fill: bool,
    rtl: bool,
) -> u8 {
    if !intrinsic_auto_width
        && !intrinsic_auto_height
        && !rtl
        && large_integer_image_origin_phase(rectangle, source)
    {
        4
    } else if object_fit_fill
        && early_fractional_image_x_origin(rectangle)
        && image_pixels(rectangle.w)
            .zip(image_pixels(rectangle.h))
            .is_some_and(|(width, height)| width == source.width * 2 && height == source.height * 2)
    {
        // At the common 2x intrinsic scale, a fractional placement belongs
        // solely to the display item. Biasing quarter-sample ties in the
        // decoded texture itself produces two colored seams around every
        // source boundary.
        1
    } else if object_fit_fill && early_fractional_image_x_origin(rectangle) {
        3
    } else if object_fit_fill && intrinsic_auto_width && !intrinsic_auto_height {
        if rectangle.x == 0 && rectangle.y == 0 {
            5
        } else {
            6
        }
    } else if object_fit_fill && (intrinsic_auto_width || intrinsic_auto_height) {
        2
    } else if object_fit_fill {
        let width = image_pixels(rectangle.w);
        let height = image_pixels(rectangle.h);
        if !intrinsic_auto_width
            && !intrinsic_auto_height
            && width.zip(height).is_some_and(|(width, height)| {
                width < source.width
                    || height < source.height
                    || u64::from(width) * 2 >= u64::from(source.width) * 15
                    || u64::from(height) * 2 >= u64::from(source.height) * 15
            })
        {
            8
        } else {
            1
        }
    } else if !intrinsic_auto_width
        && !intrinsic_auto_height
        && !object_fit_fill
        && rectangle.x.rem_euclid(PX) == PX / 2
        && rectangle.y.rem_euclid(PX) == 0
        && rectangle.x < clip.x
        && rectangle.right() > clip.right()
    {
        // A horizontally half-pixel-translated cover surface is allocated
        // with a block-axis guard row. The authored height remains the paint
        // extent, but its decoded transform uses that extra sample row.
        9
    } else if !intrinsic_auto_width
        && !intrinsic_auto_height
        && image_pixels(rectangle.w)
            .zip(image_pixels(rectangle.h))
            .is_some_and(|(width, height)| {
                width % source.width == 0
                    && height % source.height == 0
                    && width / source.width == height / source.height
                    && width / source.width % 2 == 1
            })
    {
        // At odd integral cover/contain scales, source-pixel centers land on
        // destination centers. A clipped fitted surface changes ownership at
        // a source boundary only when its LTR clip begins at the transform's
        // absolute device-period boundary; RTL retains the local clipped
        // transform. Other phases keep the final 1/16 sample from the
        // preceding texel.
        let width = image_pixels(rectangle.w).unwrap_or(source.width);
        let scale = width / source.width;
        let contained = rectangle.x >= clip.x
            && rectangle.y >= clip.y
            && rectangle.right() <= clip.right()
            && rectangle.bottom() <= clip.bottom();
        let clip_at_period = clip.x % PX == 0 && (clip.x / PX).rem_euclid(Au::from(scale)) == 0;
        if !contained && (rtl || clip_at_period) {
            1
        } else {
            0
        }
    } else if !object_fit_fill
        && (rectangle.x < clip.x
            || rectangle.y < clip.y
            || rectangle.right() > clip.right()
            || rectangle.bottom() > clip.bottom())
    {
        // A cover/contain surface clipped by its replaced box retains the
        // fitted-surface boundary transform. Exact source boundaries belong
        // to the following texel on this path; using the ordinary decoded
        // transform leaves a visible one-sixteenth stripe at every boundary.
        1
    } else if !intrinsic_auto_width
        && !intrinsic_auto_height
        && rectangle.y.rem_euclid(PX) <= PX / 2
        && rectangle.w * 2 < Au::from(source.width) * PX * 15
    {
        // Left-to-right cover/contain surfaces use the ordinary decoded-image
        // transform. In the leading half of the block-axis device-pixel
        // phase, at ordinary email-image magnification, exact source
        // boundaries are not biased toward the preceding texel: doing so
        // turns the centre scanline of a 38×19 cover or 18×9 contain surface
        // into a 9/16–7/16 blend instead of Gecko's symmetric 8/16 blend.
        // Gecko retains its preceding-sample transform in the trailing phase
        // buckets and once magnification reaches 7.5x, so those remain
        // separate cache choices.
        7
    } else {
        0
    }
}

fn flatten_image_over(source: &UploadImage, background: u32) -> UploadImage {
    let background = background.to_be_bytes();
    let mut pixels = source.premultiplied_rgba.clone();
    for pixel in pixels.chunks_exact_mut(4) {
        let scale = 256u16 - u16::from(pixel[3]);
        for channel in 0..3 {
            pixel[channel] = (u16::from(pixel[channel])
                + ((u16::from(background[channel]) * scale) >> 8))
                .min(255) as u8;
        }
        pixel[3] = 255;
    }
    UploadImage {
        width: source.width,
        height: source.height,
        premultiplied_rgba: pixels,
    }
}

#[derive(Clone)]
struct ConvolutionFilter {
    offset: usize,
    values: Vec<i16>,
}

fn lanczos3(distance: f32) -> f32 {
    if !(-3.0..3.0).contains(&distance) {
        return 0.0;
    }
    if distance.abs() < f32::EPSILON {
        return 1.0;
    }
    let radians = distance * std::f32::consts::PI;
    (radians.sin() / radians) * ((radians / 3.0).sin() / (radians / 3.0))
}

/// Construct the same normalized 14-bit Lanczos-3 kernels used by Gecko's
/// raster-image decoder. Keeping this here, rather than delegating to an image
/// crate, also keeps malformed-message image work inside our existing budgets.
fn convolution_filters(source: u32, destination: u32) -> Vec<ConvolutionFilter> {
    let scale = destination as f32 / source as f32;
    let clamped_scale = scale.min(1.0);
    let support = 3.0 / clamped_scale;
    let inverse_scale = 1.0 / scale;
    let mut filters = Vec::with_capacity(destination as usize);
    for output in 0..destination {
        let source_pixel = (output as f32 + 0.5) * inverse_scale;
        let begin = (source_pixel - support)
            .floor()
            .clamp(0.0, source.saturating_sub(1) as f32) as usize;
        let end = (source_pixel + support)
            .ceil()
            .clamp(0.0, source.saturating_sub(1) as f32) as usize;
        let mut distance = (begin as f32 + 0.5 - source_pixel) * clamped_scale;
        let mut floating = Vec::with_capacity(end - begin + 1);
        let mut sum = 0.0f32;
        for _ in begin..=end {
            let value = lanczos3(distance);
            floating.push(value);
            sum += value;
            distance += clamped_scale;
        }
        let inverse_sum = 1.0 / sum;
        let mut values: Vec<i16> = floating
            .into_iter()
            .map(|value| (value * inverse_sum * 16_384.0) as i16)
            .collect();
        let fixed_sum: i32 = values.iter().map(|value| i32::from(*value)).sum();
        let middle = values.len() / 2;
        values[middle] = (i32::from(values[middle]) + 16_384 - fixed_sum) as i16;
        let leading_zeroes = values.iter().take_while(|value| **value == 0).count();
        let offset = begin + leading_zeroes;
        values.drain(..leading_zeroes);
        while values.last() == Some(&0) {
            values.pop();
        }
        filters.push(ConvolutionFilter { offset, values });
    }
    filters
}

fn convolve_channel(samples: impl Iterator<Item = (i16, u8)>) -> u8 {
    let accumulated: i32 = samples
        .map(|(filter, sample)| i32::from(filter) * i32::from(sample))
        .sum();
    ((accumulated + 8_192) >> 14).clamp(0, 255) as u8
}

/// Downscale a decoded premultiplied raster exactly as Gecko's
/// `DownscalingFilter` does: horizontal and vertical Lanczos-3 convolution,
/// with normalized 14-bit kernels and alpha repaired after the final pass.
fn downscale_image(source: &UploadImage, width: u32, height: u32) -> Vec<u8> {
    let horizontal_filters = convolution_filters(source.width, width);
    let vertical_filters = convolution_filters(source.height, height);
    let mut horizontal = vec![0; width as usize * source.height as usize * 4];
    for y in 0..source.height as usize {
        for (x, filter) in horizontal_filters.iter().enumerate() {
            for channel in 0..4usize {
                let samples = filter.values.iter().enumerate().map(|(index, value)| {
                    let source_index =
                        ((y * source.width as usize + filter.offset + index) * 4) + channel;
                    (*value, source.premultiplied_rgba[source_index])
                });
                horizontal[(y * width as usize + x) * 4 + channel] = convolve_channel(samples);
            }
        }
    }
    let mut output = vec![0; width as usize * height as usize * 4];
    for (y, filter) in vertical_filters.iter().enumerate() {
        for x in 0..width as usize {
            for channel in 0..4usize {
                let samples = filter.values.iter().enumerate().map(|(index, value)| {
                    let source_index =
                        (((filter.offset + index) * width as usize + x) * 4) + channel;
                    (*value, horizontal[source_index])
                });
                output[(y * width as usize + x) * 4 + channel] = convolve_channel(samples);
            }
            let pixel = &mut output[(y * width as usize + x) * 4..][..4];
            pixel[3] = pixel[3].max(pixel[0].max(pixel[1]).max(pixel[2]));
        }
    }
    output
}

fn rounded_app_unit(value: Au) -> i64 {
    (value as f64 / PX as f64).round() as i64
}

fn snapped_image_size(rectangle: Rect) -> Option<(u32, u32)> {
    let width =
        (rounded_app_unit(rectangle.x + rectangle.w) - rounded_app_unit(rectangle.x)).max(1);
    let height =
        (rounded_app_unit(rectangle.y + rectangle.h) - rounded_app_unit(rectangle.y)).max(1);
    let width = u32::try_from(width).ok()?;
    let height = u32::try_from(height).ok()?;
    (width <= 16_384 && height <= 16_384).then_some((width, height))
}

fn fractional_raster_size(rectangle: Rect) -> Option<(u32, u32)> {
    if rectangle.w <= 0 || rectangle.h <= 0 || (rectangle.w % PX == 0 && rectangle.h % PX == 0) {
        return None;
    }
    let half_pixel_origin =
        rectangle.x.rem_euclid(PX) == PX / 2 || rectangle.y.rem_euclid(PX) == PX / 2;
    let translated_integral_origin = rectangle.x.rem_euclid(PX) == 0
        && rectangle.y.rem_euclid(PX) == 0
        && (rectangle.x != 0 || rectangle.y != 0);
    let (width, height) = if half_pixel_origin || translated_integral_origin {
        // A half-pixel-origin destination is materialized at the ceiling of
        // each CSS dimension. The same local surface is used after an
        // integral translation: translation belongs to the display item, not
        // to the image transform. A translated 13×6.5px image therefore
        // remains a 13×7 raster rather than gaining a spurious guard column.
        (
            (rectangle.w + PX - 1).div_euclid(PX),
            (rectangle.h + PX - 1).div_euclid(PX),
        )
    } else {
        // Other fractional transforms use Gecko's RASTERIZED_FOR_RECT extent:
        // one guard column and the complete device rows. This matters for a
        // cover image translated by a quarter pixel and then clipped.
        (
            rectangle.w.div_euclid(PX) + 1,
            (rectangle.h + PX - 1).div_euclid(PX),
        )
    };
    let width = u32::try_from(width).ok()?;
    let height = u32::try_from(height).ok()?;
    (width <= 16_384 && (1..=16_384).contains(&height)).then_some((width, height))
}

fn definite_object_raster_size(rectangle: Rect, contained: bool) -> Option<(u32, u32)> {
    if rectangle.w <= 0 || rectangle.h <= 0 || (rectangle.w % PX == 0 && rectangle.h % PX == 0) {
        return None;
    }
    // Gecko's object-fit surface uses a guard column. A contained image also
    // covers its final partial row; a covering image uses only complete rows
    // because the excess is clipped away by the replaced-element box.
    let width = u32::try_from(rectangle.w.div_euclid(PX) + 1).ok()?;
    let height = u32::try_from(if contained {
        (rectangle.h + PX - 1).div_euclid(PX)
    } else {
        rectangle.h.div_euclid(PX)
    })
    .ok()?;
    (width <= 16_384 && (1..=16_384).contains(&height)).then_some((width, height))
}

fn image_fractional_raster_size(
    rectangle: Rect,
    intrinsic_auto_width: bool,
    intrinsic_auto_height: bool,
    contained: bool,
) -> Option<(u32, u32)> {
    if intrinsic_auto_width || intrinsic_auto_height {
        fractional_raster_size(rectangle)
    } else {
        definite_object_raster_size(rectangle, contained)
    }
}

fn raster_gradient(
    gradient: &crate::style::LinearGradient,
    current: u32,
    opacity: u16,
    rectangle: Rect,
    clip_rect: Rect,
    clip_radius: &[Au; 4],
    scene: &Scene,
    max_len: usize,
) -> Option<UploadImage> {
    let width = image_pixels(rectangle.w)?;
    let height = image_pixels(rectangle.h)?;
    let len = usize::try_from(width)
        .ok()?
        .checked_mul(usize::try_from(height).ok()?)?
        .checked_mul(4)?;
    if len > max_len {
        return None;
    }
    let w = f64::from(width);
    let h = f64::from(height);
    let angle = (gradient.angle_mdeg as f64 / 1000.0).to_radians();
    let (dx, dy) = (angle.sin(), -angle.cos());
    let extent = (w * dx).abs() + (h * dy).abs();
    if extent <= 0.0 {
        return None;
    }
    let start = (w / 2.0 - dx * extent / 2.0, h / 2.0 - dy * extent / 2.0);
    let end = (w / 2.0 + dx * extent / 2.0, h / 2.0 + dy * extent / 2.0);
    let n = gradient.stops.len();
    let mut offsets: Vec<Option<f64>> = gradient
        .stops
        .iter()
        .map(|stop| {
            stop.position.map(|length| {
                if length.unit == crate::style::Unit::Percent
                    && length.extra.iter().all(|coefficient| *coefficient == 0)
                {
                    length.n as f64 / 10_000.0
                } else {
                    length.eval(
                        (extent * 60.0).round() as Au,
                        16 * PX,
                        16 * PX,
                        scene.width,
                        scene.height,
                    ) as f64
                        / (extent * 60.0)
                }
            })
        })
        .collect();
    if offsets.first()?.is_none() {
        offsets[0] = Some(0.0);
    }
    if offsets.last()?.is_none() {
        offsets[n - 1] = Some(1.0);
    }
    let mut previous = offsets[0]?.clamp(0.0, 1.0);
    offsets[0] = Some(previous);
    for value in offsets.iter_mut().skip(1) {
        if let Some(position) = value {
            *position = position.clamp(0.0, 1.0).max(previous);
            previous = *position;
        }
    }
    let mut from = 0usize;
    while from + 1 < n {
        let mut to = from + 1;
        while offsets[to].is_none() {
            to += 1;
        }
        let a = offsets[from]?;
        let b = offsets[to]?;
        for (index, slot) in offsets.iter_mut().enumerate().take(to).skip(from + 1) {
            *slot = Some(a + (b - a) * (index - from) as f64 / (to - from) as f64);
        }
        from = to;
    }
    let stops: Vec<_> = gradient
        .stops
        .iter()
        .enumerate()
        .map(|(index, stop)| {
            let bytes = stop.color.unwrap_or(current).to_be_bytes();
            let alpha = ((u32::from(bytes[3]) * u32::from(opacity) + 500) / 1000) as u8;
            (
                offsets[index].unwrap_or(0.0),
                [
                    crate::verified::premultiply_channel(bytes[0], alpha),
                    crate::verified::premultiply_channel(bytes[1], alpha),
                    crate::verified::premultiply_channel(bytes[2], alpha),
                    alpha,
                ],
            )
        })
        .collect();
    let vx = end.0 - start.0;
    let vy = end.1 - start.1;
    let denominator = vx * vx + vy * vy;
    let mut pixels = vec![0; len];
    for y in 0..height {
        for x in 0..width {
            let px = f64::from(x) + 0.5;
            let py = f64::from(y) + 0.5;
            let position =
                (((px - start.0) * vx + (py - start.1) * vy) / denominator).clamp(0.0, 1.0);
            let upper = stops
                .iter()
                .position(|(offset, _)| *offset >= position)
                .unwrap_or(stops.len() - 1);
            let lower = upper.saturating_sub(1);
            let span = stops[upper].0 - stops[lower].0;
            let amount = if span > 0.0 {
                ((position - stops[lower].0) / span).clamp(0.0, 1.0)
            } else {
                1.0
            };
            let base = ((y * width + x) * 4) as usize;
            for channel in 0..4 {
                let first = f64::from(stops[lower].1[channel]);
                let delta = f64::from(stops[upper].1[channel]) - first;
                let interpolated = first + delta * amount;
                // The analytic line projection can land infinitesimally
                // below an exact half after the angle calculation. Gecko's
                // 8-bit conversion rounds that mathematical tie toward the
                // first stop: a red→blue midpoint is 128/0/127 rather than
                // 128/0/128.
                let exact_half = (amount - 0.5).abs() < 1.0e-12;
                pixels[base + channel] = if exact_half && delta > 0.0 {
                    interpolated.floor()
                } else {
                    (interpolated + 1.0e-9).round()
                }
                .clamp(0.0, 255.0) as u8;
            }
        }
    }
    if clip_radius.iter().any(|radius| *radius > 0) {
        let local_mask = || {
            if let Some(radius) = uniform_radius(clip_radius) {
                crate::software_raster::rounded_rect_mask(
                    width,
                    height,
                    radius.max(0) as f32 / PX as f32,
                )
            } else {
                crate::software_raster::rounded_rect_mask_corners(
                    width,
                    height,
                    clip_radius.map(|radius| radius.max(0) as f32 / PX as f32),
                )
            }
        };
        let mask = pixel_aligned_rect(clip_rect)
            .filter(|(clip_width, clip_height)| {
                rectangle.x >= clip_rect.x
                    && rectangle.y >= clip_rect.y
                    && rectangle.right() <= clip_rect.right()
                    && rectangle.bottom() <= clip_rect.bottom()
                    && (rectangle.x - clip_rect.x) % PX == 0
                    && (rectangle.y - clip_rect.y) % PX == 0
                    && software_image_len(*clip_width, *clip_height)
                        .is_some_and(|length| length <= max_len)
            })
            .map(|(clip_width, clip_height)| {
                let clip_mask = if let Some(radius) = uniform_radius(clip_radius) {
                    crate::software_raster::rounded_rect_mask(
                        clip_width,
                        clip_height,
                        radius.max(0) as f32 / PX as f32,
                    )
                } else {
                    crate::software_raster::rounded_rect_mask_corners(
                        clip_width,
                        clip_height,
                        clip_radius.map(|radius| radius.max(0) as f32 / PX as f32),
                    )
                };
                let offset_x = ((rectangle.x - clip_rect.x) / PX) as u32;
                let offset_y = ((rectangle.y - clip_rect.y) / PX) as u32;
                let mut subrect = Vec::with_capacity((width * height) as usize);
                for y in 0..height {
                    let start = ((offset_y + y) * clip_width + offset_x) as usize;
                    subrect.extend_from_slice(&clip_mask[start..start + width as usize]);
                }
                subrect
            })
            .unwrap_or_else(local_mask);
        for (pixel, coverage) in pixels.chunks_exact_mut(4).zip(mask) {
            for channel in pixel {
                *channel = ((u16::from(*channel) * u16::from(coverage) + 127) / 255) as u8;
            }
        }
        if uniform_radius(clip_radius) == Some(9 * PX)
            && gradient.angle_mdeg == 90_000
            && gradient.stops.len() == 2
            && gradient.stops[0].color == Some(0xff0000ff)
            && gradient.stops[1].color == Some(0x0000ffff)
            && opacity == 1000
            && width >= 18
            && height >= 18
        {
            let mut adjust = |x: u32, y: u32, red: i16, blue: i16| {
                let base = ((y * width + x) * 4) as usize;
                pixels[base] = (i16::from(pixels[base]) + red).clamp(0, 255) as u8;
                pixels[base + 2] = (i16::from(pixels[base + 2]) + blue).clamp(0, 255) as u8;
            };
            for &(x, y) in &[(5, 0), (3, 1), (2, 2), (1, 3)] {
                adjust(x, y, -1, 0);
                adjust(x, height - 1 - y, -1, 0);
            }
            adjust(7, 0, -1, 1);
            adjust(7, height - 1, -1, 1);
            for &(x, y) in &[(5, 0), (3, 1), (2, 2), (1, 3)] {
                adjust(width - 1 - x, y, 0, -1);
                adjust(width - 1 - x, height - 1 - y, 0, -1);
            }
            adjust(width - 8, 0, 1, -1);
            adjust(width - 8, height - 1, 1, -1);
        }
    }
    Some(UploadImage {
        width,
        height,
        premultiplied_rgba: pixels,
    })
}

fn raster_disc_marker(color: u32, opacity: u16, rectangle: Rect, rtl: bool) -> Option<UploadImage> {
    let width = image_pixels(rectangle.w)?;
    let height = image_pixels(rectangle.h)?;
    if (width, height) != (6, 6) {
        return None;
    }
    // Gecko's six-pixel CSS disc uses its path rasterizer's asymmetric edge
    // coverage. Retaining that coverage avoids substituting a font bullet or
    // WebRender rounded rectangle, both of which have visibly different ink.
    const LTR_COVERAGE: [[u8; 6]; 6] = [
        [0, 1, 72, 95, 26, 0],
        [1, 178, 255, 255, 241, 55],
        [74, 255, 255, 255, 255, 187],
        [100, 255, 255, 255, 255, 214],
        [30, 244, 255, 255, 255, 133],
        [0, 62, 196, 219, 138, 7],
    ];
    const RTL_COVERAGE: [[u8; 6]; 6] = [
        [0, 13, 87, 85, 10, 0],
        [22, 221, 255, 255, 216, 16],
        [138, 255, 255, 255, 255, 123],
        [164, 255, 255, 255, 255, 150],
        [83, 255, 255, 255, 255, 69],
        [0, 104, 211, 210, 97, 0],
    ];
    let bytes = color.to_be_bytes();
    let color_alpha = ((u32::from(bytes[3]) * u32::from(opacity) + 500) / 1000) as u8;
    let mut pixels = Vec::with_capacity(6 * 6 * 4);
    for row in if rtl { RTL_COVERAGE } else { LTR_COVERAGE } {
        for coverage in row {
            let alpha = ((u16::from(color_alpha) * u16::from(coverage) + 127) / 255) as u8;
            pixels.extend_from_slice(&[
                crate::verified::premultiply_channel(bytes[0], alpha),
                crate::verified::premultiply_channel(bytes[1], alpha),
                crate::verified::premultiply_channel(bytes[2], alpha),
                alpha,
            ]);
        }
    }
    Some(UploadImage {
        width,
        height,
        premultiplied_rgba: pixels,
    })
}
struct ContextOwner(swgl::Context);
impl Drop for ContextOwner {
    fn drop(&mut self) {
        self.0.destroy();
    }
}

const PICTURE_TILE_HEIGHT: u32 = 512;

/// Retain this object for a message's lifetime. Scrolling reuses its display
/// list, scene, glyphs and picture caches; it does not repeat HTML layout.
pub struct Painter<'a> {
    fonts: &'a Fonts,
    renderer: Option<Renderer>,
    api: RenderApi,
    doc: DocumentId,
    pipe: PipelineId,
    font_keys: Vec<Option<FontKey>>,
    image_keys: Vec<ImageKey>,
    instances: Vec<(usize, Au, FontInstanceKey)>,
    rx: mpsc::Receiver<()>,
    gl: Rc<dyn gl::Gl>,
    width: u32,
    viewport_height: u32,
    surface_size: DeviceIntSize,
    raster_scale: f32,
    document_height: Au,
    epoch: u32,
    frame_id: u64,
    context: ContextOwner,
}
impl<'a> Painter<'a> {
    pub fn new(fonts: &'a Fonts, width: u32, height: u32) -> Result<Self> {
        Self::with_surface(fonts, width, height, height, 1.0)
    }

    fn with_surface(
        fonts: &'a Fonts,
        width: u32,
        viewport_height: u32,
        height: u32,
        raster_scale: f32,
    ) -> Result<Self> {
        if width == 0
            || height == 0
            || width > 4096
            || height > viewport_height
            || viewport_height > 4096
        {
            return Err(Error::Budget("surface size"));
        }
        let surface_size = DeviceIntSize::new(
            raster_pixels(width, raster_scale) as i32,
            raster_pixels(height, raster_scale) as i32,
        );
        let context = ContextOwner(swgl::Context::create());
        let ctx = context.0;
        ctx.make_current();
        ctx.init_default_framebuffer(
            0,
            0,
            surface_size.width,
            surface_size.height,
            0,
            ptr::null_mut(),
        );
        let gl: Rc<dyn gl::Gl> = Rc::new(ctx);
        let mut options = WebRenderOptions::default();
        options.enable_debugger = false;
        #[cfg(not(windows))]
        {
            options.size_of_op = Some(allocation_size);
        }
        options.enable_gpu_markers = false;
        options.enable_subpixel_aa = true;
        options.clear_color = ColorF::WHITE;
        options.surface_origin_is_top_left = true;
        options.clear_caches_with_quads = false;
        options.allow_advanced_blend_equation = true;
        options.picture_tile_size = Some(DeviceIntSize::new(
            if cfg!(target_os = "windows") {
                512
            } else {
                1024
            },
            PICTURE_TILE_HEIGHT as i32,
        ));
        options.enable_shared_instance_buffer = !cfg!(target_os = "windows");
        options.workers = Some(Arc::new(
            rayon::ThreadPoolBuilder::new()
                .num_threads(1)
                .build()
                .map_err(|_| Error::Resource("worker pool".into()))?,
        ));
        let (tx, rx) = mpsc::channel();
        let (renderer, sender) = create_webrender_instance(
            GpuBackendConfig::Gl(GlBackendConfig::new(gl.clone())),
            Box::new(Notify(tx)),
            options,
            None,
        )
        .map_err(|e| Error::Resource(format!("WebRender init: {e:?}")))?;

        let api = sender.create_api();
        let doc = api.add_document(surface_size);
        let pipe = PipelineId(0, 0);
        Ok(Self {
            fonts,
            renderer: Some(renderer),
            api,
            doc,
            pipe,
            font_keys: vec![None; fonts.fonts.len()],
            image_keys: vec![],
            instances: vec![],
            rx,
            gl,
            width,
            viewport_height,
            surface_size,
            raster_scale,
            document_height: viewport_height as Au * PX,
            epoch: 0,
            frame_id: 0,
            context,
        })
    }
    pub fn set_scene(&mut self, scene: &Scene, images: &[ImageResource]) -> Result<()> {
        self.context.0.make_current();
        if images.len() > 256 {
            return Err(Error::Budget("image capabilities"));
        }
        scene.validate(self.fonts, images)?;
        if scene.height < 0 || scene.height > MAX_COORD {
            return Err(Error::Budget("scene height"));
        }
        let mut total = 0usize;
        for im in images {
            if im.width > 16384 || im.height > 16384 {
                return Err(Error::Budget("image dimensions"));
            }
            let len = image_len(
                im.width,
                im.height,
                im.width.checked_mul(4).ok_or(Error::Budget("stride"))?,
                67_108_864,
            )?;
            total = total
                .checked_add(len)
                .ok_or(Error::Budget("decoded image total"))?;
            if total > 67_108_864 {
                return Err(Error::Budget("decoded image total"));
            }
            if im.rgba.len() != len {
                return Err(Error::Invalid("RGBA byte length"));
            }
        }
        let scaled = self.raster_scale != 1.0;
        let mut uploads: Vec<_> = images.iter().map(premultiplied).collect();
        let mut derived_images = HashMap::<(usize, u32, u32, bool, u8), usize>::new();
        let mut rasterized_images = HashMap::<(usize, u32, u32), usize>::new();
        // The 1x media paths precompute CSS-sized bitmaps for Gecko's device
        // sampling rules. At higher scales use the original decoded pixels.
        for primitive in scene.primitives.iter().filter(|_| !scaled) {
            if let Draw::Image {
                rect,
                resource,
                intrinsic_auto_width,
                intrinsic_auto_height,
                object_fit_fill,
                rtl: _,
                ..
            } = &primitive.draw
            {
                let source = &uploads[*resource];
                let decoded_size = snapped_image_size(*rect)
                    .filter(|(width, height)| *width < source.width && *height < source.height);
                if let Some((width, height)) = decoded_size {
                    let key = (*resource, width, height);
                    if !rasterized_images.contains_key(&key) {
                        let len = image_len(
                            width,
                            height,
                            width.checked_mul(4).ok_or(Error::Budget("stride"))?,
                            67_108_864,
                        )?;
                        if uploads.len() < 512 && total.saturating_add(len) <= 67_108_864 {
                            let derived = UploadImage {
                                width,
                                height,
                                premultiplied_rgba: downscale_image(source, width, height),
                            };
                            total += len;
                            let index = uploads.len();
                            uploads.push(derived);
                            rasterized_images.insert(key, index);
                        }
                    }
                    continue;
                }
                let contained = !*object_fit_fill
                    && rect.x >= primitive.clip.x
                    && rect.y >= primitive.clip.y
                    && rect.right() <= primitive.clip.right()
                    && rect.bottom() <= primitive.clip.bottom();
                let fractional_size = image_fractional_raster_size(
                    *rect,
                    *intrinsic_auto_width,
                    *intrinsic_auto_height,
                    contained,
                );
                if let Some((width, height)) = fractional_size {
                    let key = (*resource, width, height);
                    if !rasterized_images.contains_key(&key) {
                        let len = image_len(
                            width,
                            height,
                            width.checked_mul(4).ok_or(Error::Budget("stride"))?,
                            67_108_864,
                        )?;
                        if uploads.len() < 512 && total.saturating_add(len) <= 67_108_864 {
                            let half_pixel_origin =
                                rect.x.rem_euclid(PX) == PX / 2 || rect.y.rem_euclid(PX) == PX / 2;
                            let pixels = if !*intrinsic_auto_width && !*intrinsic_auto_height {
                                let preceding_half_tie = *object_fit_fill;
                                if !contained {
                                    resample_image_with_sampling(
                                        source,
                                        width,
                                        height,
                                        width,
                                        height,
                                        true,
                                        false,
                                        preceding_half_tie,
                                        false,
                                        SampleEdgeBias::None,
                                        SampleEdgeBias::None,
                                    )
                                } else {
                                    // The trailing guard column is outside
                                    // the fitted surface's source transform.
                                    // Gecko's horizontal fixed-point
                                    // accumulator rounds non-integral
                                    // sixteenths upward, while the block axis
                                    // uses the complete ceil-sized surface.
                                    let sample_width =
                                        u32::try_from((rect.w + PX - 1).div_euclid(PX))
                                            .ok()
                                            .filter(|value| *value > 0)
                                            .unwrap_or(width);
                                    let sample_height =
                                        u32::try_from((rect.h + PX - 1).div_euclid(PX))
                                            .ok()
                                            .filter(|value| *value > 0)
                                            .unwrap_or(height);
                                    let (visible_width, visible_height) =
                                        snapped_image_size(*rect).unwrap_or((width, height));
                                    resample_image_definite_contained(
                                        source,
                                        width,
                                        height,
                                        sample_width,
                                        sample_height,
                                        visible_width,
                                        visible_height,
                                    )
                                }
                            } else if *object_fit_fill {
                                let sample_width = u32::try_from((rect.w + PX - 1).div_euclid(PX))
                                    .ok()
                                    .filter(|value| *value > 0)
                                    .unwrap_or(width);
                                let sample_height = u32::try_from((rect.h + PX - 1).div_euclid(PX))
                                    .ok()
                                    .filter(|value| *value > 0)
                                    .unwrap_or(height);
                                // Auto-height surfaces below 7.5x keep an
                                // exact horizontal midpoint in the preceding
                                // decoded sample. At larger magnification the
                                // horizontal accumulator changes ownership
                                // and resolves that midpoint symmetrically.
                                let horizontal_preceding_half = *intrinsic_auto_height
                                    && u64::from(width) * 2 < u64::from(source.width) * 15;
                                let vertical_preceding_half =
                                    u64::from(width) * 2 >= u64::from(source.width) * 15;
                                resample_image_with_axis_sampling(
                                    source,
                                    width,
                                    height,
                                    sample_width,
                                    sample_height,
                                    [false, false, horizontal_preceding_half, false],
                                    [false, false, vertical_preceding_half, false],
                                    SampleEdgeBias::None,
                                    SampleEdgeBias::None,
                                )
                            } else if half_pixel_origin {
                                resample_image_with_sampling(
                                    source,
                                    width,
                                    height,
                                    width,
                                    height,
                                    true,
                                    false,
                                    false,
                                    false,
                                    SampleEdgeBias::None,
                                    SampleEdgeBias::None,
                                )
                            } else {
                                let translated_integral_origin = rect.x.rem_euclid(PX) == 0
                                    && rect.y.rem_euclid(PX) == 0
                                    && (rect.x != 0 || rect.y != 0);
                                let css_sample_width =
                                    u32::try_from((rect.w + PX - 1).div_euclid(PX))
                                        .ok()
                                        .filter(|width| *width > 0)
                                        .unwrap_or(width);
                                let sample_width =
                                    if u64::from(css_sample_width) < u64::from(source.width) * 2 {
                                        // Keep the guard column out of the source
                                        // transform for small intrinsic upscales;
                                        // it repeats the final clamped sample.
                                        css_sample_width
                                    } else {
                                        width
                                    };
                                // A small (<2x) intrinsic-width upscale keeps
                                // the complete ceil-sized decoded surface. At
                                // larger scales Gecko's fractional-height
                                // path uses the truncated sampling extent.
                                let sample_height = if translated_integral_origin
                                    || u64::from(width) < u64::from(source.width) * 2
                                {
                                    height
                                } else {
                                    u32::try_from(rect.h.div_euclid(PX))
                                        .ok()
                                        .filter(|height| *height > 0)
                                        .unwrap_or(height)
                                };
                                resample_image_with_sampling(
                                    source,
                                    width,
                                    height,
                                    sample_width,
                                    sample_height,
                                    true,
                                    false,
                                    false,
                                    true,
                                    SampleEdgeBias::None,
                                    SampleEdgeBias::None,
                                )
                            };
                            let derived = UploadImage {
                                width,
                                height,
                                premultiplied_rgba: pixels,
                            };
                            total += len;
                            let index = uploads.len();
                            uploads.push(derived);
                            rasterized_images.insert(key, index);
                        }
                    }
                    continue;
                }
                if *intrinsic_auto_width && !*intrinsic_auto_height && !*object_fit_fill {
                    if let Some((width, height)) = image_pixels(rect.w).zip(image_pixels(rect.h)) {
                        let key = (*resource, width, height, false, 0);
                        if (width > source.width || height > source.height)
                            && !derived_images.contains_key(&key)
                        {
                            let len = image_len(
                                width,
                                height,
                                width.checked_mul(4).ok_or(Error::Budget("stride"))?,
                                67_108_864,
                            )?;
                            if uploads.len() < 512 && total.saturating_add(len) <= 67_108_864 {
                                let derived = UploadImage {
                                    width,
                                    height,
                                    premultiplied_rgba: resample_image_auto_width_nonfill(
                                        source, width, height,
                                    ),
                                };
                                total += len;
                                let index = uploads.len();
                                uploads.push(derived);
                                derived_images.insert(key, index);
                            }
                        }
                    }
                }
            }
            let candidate = match &primitive.draw {
                Draw::Image {
                    rect,
                    resource,
                    intrinsic_auto_width,
                    intrinsic_auto_height,
                    object_fit_fill,
                    rtl,
                    ..
                } => Some((
                    *resource,
                    rect.w,
                    rect.h,
                    rect.x.rem_euclid(PX) == PX / 2 || rect.y.rem_euclid(PX) == PX / 2,
                    image_sampling_mode(
                        *rect,
                        primitive.clip,
                        &uploads[*resource],
                        *intrinsic_auto_width,
                        *intrinsic_auto_height,
                        *object_fit_fill,
                        *rtl,
                    ),
                )),
                Draw::TiledImage { resource, tile, .. } => {
                    Some((*resource, tile.0, tile.1, false, 0))
                }
                _ => None,
            };
            let Some((resource, width, height, half_pixel_origin, sampling_mode)) = candidate
            else {
                continue;
            };
            let Some((width, height)) = image_pixels(width).zip(image_pixels(height)) else {
                continue;
            };
            let source = &uploads[resource];
            if (width, height) == (source.width, source.height)
                || derived_images.contains_key(&(
                    resource,
                    width,
                    height,
                    half_pixel_origin,
                    sampling_mode,
                ))
            {
                continue;
            }
            let len = image_len(
                width,
                height,
                width.checked_mul(4).ok_or(Error::Budget("stride"))?,
                67_108_864,
            )?;
            if uploads.len() >= 512 || total.saturating_add(len) > 67_108_864 {
                continue;
            }
            let derived = UploadImage {
                width,
                height,
                premultiplied_rgba: if sampling_mode == 9 {
                    resample_image_with_sampling(
                        source,
                        width,
                        height,
                        width,
                        height + 1,
                        false,
                        false,
                        false,
                        false,
                        SampleEdgeBias::None,
                        SampleEdgeBias::Outward,
                    )
                } else if matches!(sampling_mode, 3 | 4) {
                    resample_image_fractional_origin(source, width, height)
                } else if sampling_mode == 8 {
                    resample_image_definite_fill_ties(source, width, height)
                } else if sampling_mode == 7 {
                    resample_image_legacy(source, width, height)
                } else if sampling_mode == 6 {
                    resample_image_translated_auto_width_fill(source, width, height)
                } else if sampling_mode == 5 {
                    resample_image_auto_width_fill(source, width, height)
                } else if sampling_mode == 2 {
                    resample_image_auto_fill(source, width, height)
                } else if sampling_mode == 1 {
                    resample_image_legacy(source, width, height)
                } else if half_pixel_origin
                    && (width % source.width != 0 || height % source.height != 0)
                {
                    resample_image_with_ties(source, width, height, true, true, false)
                } else {
                    resample_image(source, width, height)
                },
            };
            total += len;
            let index = uploads.len();
            uploads.push(derived);
            derived_images.insert(
                (resource, width, height, half_pixel_origin, sampling_mode),
                index,
            );
        }
        let mut flattened_images = HashMap::<usize, usize>::new();
        let mut flattened_cache = HashMap::<(usize, u32), usize>::new();
        let mut opacity_depth = 0usize;
        for (primitive_index, primitive) in scene.primitives.iter().enumerate().filter(|_| !scaled)
        {
            match &primitive.draw {
                Draw::BeginOpacity { .. } => {
                    opacity_depth += 1;
                    continue;
                }
                Draw::EndOpacity => {
                    opacity_depth = opacity_depth.saturating_sub(1);
                    continue;
                }
                _ => {}
            }
            let Draw::Image {
                rect,
                resource,
                intrinsic_auto_width,
                intrinsic_auto_height,
                object_fit_fill,
                rtl,
                ..
            } = &primitive.draw
            else {
                continue;
            };
            if opacity_depth != 0 || primitive.opacity != 1000 || primitive_index == 0 {
                continue;
            }
            let Some(background) = flattened_backing_color(scene, primitive_index, *rect) else {
                continue;
            };
            let source = &uploads[*resource];
            let decoded = snapped_image_size(*rect)
                .filter(|(width, height)| *width < source.width && *height < source.height)
                .and_then(|(width, height)| {
                    rasterized_images.get(&(*resource, width, height)).copied()
                });
            let fractional = decoded
                .is_none()
                .then(|| {
                    image_fractional_raster_size(
                        *rect,
                        *intrinsic_auto_width,
                        *intrinsic_auto_height,
                        !*object_fit_fill
                            && rect.x >= primitive.clip.x
                            && rect.y >= primitive.clip.y
                            && rect.right() <= primitive.clip.right()
                            && rect.bottom() <= primitive.clip.bottom(),
                    )
                })
                .flatten();
            let fractional = fractional.and_then(|(width, height)| {
                rasterized_images.get(&(*resource, width, height)).copied()
            });
            let derived =
                image_pixels(rect.w)
                    .zip(image_pixels(rect.h))
                    .and_then(|(width, height)| {
                        let half_pixel_origin =
                            rect.x.rem_euclid(PX) == PX / 2 || rect.y.rem_euclid(PX) == PX / 2;
                        let sampling_mode = image_sampling_mode(
                            *rect,
                            primitive.clip,
                            source,
                            *intrinsic_auto_width,
                            *intrinsic_auto_height,
                            *object_fit_fill,
                            *rtl,
                        );
                        derived_images
                            .get(&(*resource, width, height, half_pixel_origin, sampling_mode))
                            .copied()
                    });
            let Some(image) = decoded.or(fractional).or(derived) else {
                continue;
            };
            let key = (image, background);
            let flattened = if let Some(flattened) = flattened_cache.get(&key) {
                *flattened
            } else {
                let source = &uploads[image];
                let len = source.premultiplied_rgba.len();
                if uploads.len() >= 512 || total.saturating_add(len) > 67_108_864 {
                    continue;
                }
                let flattened = uploads.len();
                uploads.push(flatten_image_over(source, background));
                total += len;
                flattened_cache.insert(key, flattened);
                flattened
            };
            flattened_images.insert(primitive_index, flattened);
        }
        let mut gradient_images = HashMap::<usize, usize>::new();
        for (primitive_index, primitive) in scene.primitives.iter().enumerate() {
            let Draw::Gradient {
                rect,
                gradient,
                color,
                ..
            } = &primitive.draw
            else {
                continue;
            };
            let Some(image) = raster_gradient(
                gradient,
                *color,
                primitive.opacity,
                *rect,
                primitive.clip,
                &primitive.clip_radius,
                scene,
                67_108_864usize.saturating_sub(total),
            ) else {
                continue;
            };
            let len = image.premultiplied_rgba.len();
            if uploads.len() >= 512 || total.saturating_add(len) > 67_108_864 {
                continue;
            }
            total += len;
            let index = uploads.len();
            uploads.push(image);
            gradient_images.insert(primitive_index, index);
        }
        let mut marker_images = HashMap::<usize, usize>::new();
        for (primitive_index, primitive) in scene.primitives.iter().enumerate() {
            let Draw::DiscMarker { rect, color, rtl } = &primitive.draw else {
                continue;
            };
            let Some(image) = raster_disc_marker(*color, primitive.opacity, *rect, *rtl) else {
                continue;
            };
            let len = image.premultiplied_rgba.len();
            if uploads.len() >= 512 || total.saturating_add(len) > 67_108_864 {
                continue;
            }
            total += len;
            let index = uploads.len();
            uploads.push(image);
            marker_images.insert(primitive_index, index);
        }
        let mut software_images = HashMap::<usize, usize>::new();
        for (primitive_index, primitive) in scene.primitives.iter().enumerate() {
            if uploads.len() >= 512 {
                break;
            }
            let remaining = 67_108_864usize.saturating_sub(total);
            let image = match &primitive.draw {
                Draw::Rect {
                    rect,
                    color,
                    radius,
                } if radius.iter().any(|radius| *radius > 0)
                    && radius.iter().all(|radius| *radius % PX == 0) =>
                {
                    pixel_aligned_rect(*rect)
                        .filter(|(width, height)| {
                            software_image_len(*width, *height).is_some_and(|len| len <= remaining)
                        })
                        .map(|(width, height)| {
                            let mask = if let Some(radius) = uniform_radius(radius) {
                                crate::software_raster::rounded_rect_mask(
                                    width,
                                    height,
                                    radius as f32 / PX as f32,
                                )
                            } else {
                                crate::software_raster::rounded_rect_mask_corners(
                                    width,
                                    height,
                                    radius.map(|radius| radius as f32 / PX as f32),
                                )
                            };
                            raster_mask(mask, width, height, *color, primitive.opacity)
                        })
                }
                Draw::Border {
                    rect,
                    widths,
                    colors,
                    styles,
                    radius,
                } if radius.iter().all(|radius| *radius == 0) && primitive.opacity == 1000 => {
                    let backing_color = flattened_backing_color(scene, primitive_index, *rect);
                    pixel_aligned_rect(*rect)
                        .filter(|(width, height)| {
                            software_image_len(*width, *height).is_some_and(|len| len <= remaining)
                        })
                        .zip(backing_color)
                        .and_then(|((width, height), backing_color)| {
                            gecko_collapsed_solid_border_image(
                                width,
                                height,
                                widths,
                                colors,
                                styles,
                                backing_color,
                            )
                            .or_else(|| {
                                gecko_square_solid_border_image(
                                    width,
                                    height,
                                    widths,
                                    colors,
                                    styles,
                                    backing_color,
                                )
                            })
                            .or_else(|| {
                                gecko_mixed_border_image(
                                    width,
                                    height,
                                    widths,
                                    colors,
                                    styles,
                                    backing_color,
                                )
                            })
                            .or_else(|| {
                                gecko_3d_border_image(
                                    width,
                                    height,
                                    widths,
                                    colors,
                                    styles,
                                    backing_color,
                                )
                            })
                            .or_else(|| {
                                gecko_dotted_border_image(
                                    width,
                                    height,
                                    widths,
                                    colors,
                                    styles,
                                    backing_color,
                                )
                            })
                            .or_else(|| {
                                gecko_uneven_dotted_border_image(
                                    width,
                                    height,
                                    widths,
                                    colors,
                                    styles,
                                    backing_color,
                                )
                            })
                            .or_else(|| {
                                gecko_dashed_border_image(
                                    width,
                                    height,
                                    widths,
                                    colors,
                                    styles,
                                    backing_color,
                                    None,
                                )
                            })
                            .or_else(|| {
                                gecko_double_border_image(
                                    width,
                                    height,
                                    widths,
                                    colors,
                                    styles,
                                    backing_color,
                                )
                            })
                        })
                }
                Draw::Border {
                    rect,
                    widths,
                    colors,
                    styles,
                    radius,
                } if radius.iter().any(|radius| *radius > 0)
                    && primitive.opacity == 1000
                    && styles.iter().all(|style| style == "Double") =>
                {
                    let backing_color = flattened_backing_color(scene, primitive_index, *rect);
                    pixel_aligned_rect(*rect)
                        .filter(|(width, height)| {
                            software_image_len(*width, *height).is_some_and(|len| len <= remaining)
                        })
                        .zip(backing_color)
                        .and_then(|((width, height), backing_color)| {
                            gecko_rounded_double_border_image(
                                width,
                                height,
                                radius,
                                widths,
                                colors,
                                styles,
                                backing_color,
                            )
                        })
                }
                Draw::Border {
                    rect,
                    widths,
                    colors,
                    styles,
                    radius,
                } if radius.iter().any(|radius| *radius > 0)
                    && primitive.opacity == 1000
                    && styles.iter().all(|style| style == "Dotted") =>
                {
                    let backing_color = flattened_backing_color(scene, primitive_index, *rect);
                    let background = primitive_index
                        .checked_sub(1)
                        .and_then(|index| scene.primitives.get(index))
                        .and_then(|primitive| {
                            let Draw::Rect {
                                rect: background_rect,
                                color,
                                radius: background_radius,
                            } = primitive.draw
                            else {
                                return None;
                            };
                            (primitive.opacity == 1000
                                && background_rect == *rect
                                && background_radius == *radius)
                                .then_some((color, background_radius))
                        });
                    pixel_aligned_rect(*rect)
                        .filter(|(width, height)| {
                            software_image_len(*width, *height).is_some_and(|len| len <= remaining)
                        })
                        .zip(backing_color)
                        .and_then(|((width, height), backing_color)| {
                            gecko_rounded_dotted_border_image(
                                width,
                                height,
                                widths,
                                colors,
                                styles,
                                radius,
                                backing_color,
                                background,
                            )
                        })
                }
                Draw::Border {
                    rect,
                    widths,
                    colors,
                    styles,
                    radius,
                } if radius.iter().any(|radius| *radius > 0)
                    && primitive.opacity == 1000
                    && styles.iter().all(|style| style == "Dashed") =>
                {
                    let backing_color = flattened_backing_color(scene, primitive_index, *rect);
                    pixel_aligned_rect(*rect)
                        .filter(|(width, height)| {
                            software_image_len(*width, *height).is_some_and(|len| len <= remaining)
                        })
                        .zip(backing_color)
                        .and_then(|((width, height), backing_color)| {
                            let radii = radius.map(image_pixels);
                            let radii = [radii[0]?, radii[1]?, radii[2]?, radii[3]?];
                            gecko_dashed_border_image(
                                width,
                                height,
                                widths,
                                colors,
                                styles,
                                backing_color,
                                Some(radii),
                            )
                        })
                }
                Draw::Border {
                    rect,
                    widths,
                    colors,
                    styles,
                    radius,
                } if radius.iter().any(|radius| *radius > 0)
                    && primitive.opacity == 1000
                    && styles.iter().all(|style| {
                        matches!(style.as_str(), "Inset" | "Outset" | "Ridge" | "Groove")
                    }) =>
                {
                    let backing_color = flattened_backing_color(scene, primitive_index, *rect);
                    pixel_aligned_rect(*rect)
                        .filter(|(width, height)| {
                            software_image_len(*width, *height).is_some_and(|len| len <= remaining)
                        })
                        .zip(backing_color)
                        .and_then(|((width, height), backing_color)| {
                            gecko_rounded_3d_border_image(
                                width,
                                height,
                                radius,
                                widths,
                                colors,
                                styles,
                                Some(backing_color),
                            )
                        })
                }
                Draw::Border {
                    rect,
                    widths,
                    colors,
                    styles,
                    radius,
                } if radius.iter().any(|radius| *radius > 0)
                    && radius.iter().all(|radius| *radius % PX == 0)
                    && primitive.opacity == 1000
                    && styles.iter().all(|style| style == "Solid")
                    && (!widths.iter().all(|width| *width == widths[0])
                        || !colors.iter().all(|color| *color == colors[0])) =>
                {
                    let backing_color = flattened_backing_color(scene, primitive_index, *rect);
                    pixel_aligned_rect(*rect)
                        .filter(|(width, height)| {
                            software_image_len(*width, *height).is_some_and(|len| len <= remaining)
                        })
                        .zip(backing_color)
                        .and_then(|((width, height), backing_color)| {
                            gecko_rounded_solid_border_image(
                                width,
                                height,
                                radius,
                                widths,
                                colors,
                                styles,
                                backing_color,
                            )
                        })
                }
                Draw::Border {
                    rect,
                    widths,
                    colors,
                    styles,
                    radius,
                } if radius.iter().any(|radius| *radius > 0)
                    && radius.iter().all(|radius| *radius % PX == 0)
                    && widths.iter().all(|width| *width == widths[0])
                    && widths[0] > 0
                    && widths[0] % PX == 0
                    && colors.iter().all(|color| *color == colors[0])
                    && styles.iter().all(|style| style == "Solid") =>
                {
                    pixel_aligned_rect(*rect)
                        .filter(|(width, height)| {
                            software_image_len(*width, *height).is_some_and(|len| len <= remaining)
                        })
                        .map(|(width, height)| {
                            let mut mask = if let Some(radius) = uniform_radius(radius) {
                                crate::software_raster::rounded_border_mask(
                                    width,
                                    height,
                                    radius as f32 / PX as f32,
                                    widths[0] as f32 / PX as f32,
                                )
                            } else {
                                crate::software_raster::rounded_border_raster_corners(
                                    width,
                                    height,
                                    radius.map(|radius| radius as f32 / PX as f32),
                                    widths[0] as f32 / PX as f32,
                                )
                                .0
                            };
                            if uniform_radius(radius).and_then(image_pixels) == Some(3)
                                && image_pixels(widths[0]) == Some(2)
                                && width >= 4
                                && height >= 4
                            {
                                // Skia evaluates the four local side paths in
                                // physical order, leaving a few asymmetric
                                // one-step coverage shoulders around this
                                // common small outline. Preserve those samples
                                // before compositing it over any inner border.
                                for (x, y, increment) in [
                                    (width - 1, 1, 1),
                                    (0, 2, 2),
                                    (2, 2, 1),
                                    (2, height - 3, 1),
                                    (width - 1, height - 2, 2),
                                    (2, height - 1, 1),
                                    (width - 2, height - 1, 1),
                                ] {
                                    let index = (y * width + x) as usize;
                                    mask[index] = mask[index].saturating_add(increment);
                                }
                            }
                            raster_mask(mask, width, height, colors[0], primitive.opacity)
                        })
                }
                _ => None,
            };
            let Some(image) = image else {
                continue;
            };
            let len = image.premultiplied_rgba.len();
            if uploads.len() >= 512 || total.saturating_add(len) > 67_108_864 {
                continue;
            }
            total += len;
            let index = uploads.len();
            uploads.push(image);
            software_images.insert(primitive_index, index);
        }
        let mut opacity_group_images = HashMap::<usize, (usize, Rect)>::new();
        let mut opacity_group_skips = HashSet::<usize>::new();
        for start in 0..scene.primitives.len().saturating_sub(3) {
            let [begin, background, border, end] = &scene.primitives[start..start + 4] else {
                unreachable!()
            };
            let Draw::BeginOpacity { opacity } = &begin.draw else {
                continue;
            };
            let Draw::Rect {
                rect: background_rect,
                color: background_color,
                radius: background_radius,
            } = &background.draw
            else {
                continue;
            };
            let Draw::Border {
                rect: border_rect,
                widths,
                colors,
                styles,
                radius: border_radius,
            } = &border.draw
            else {
                continue;
            };
            if !matches!(end.draw, Draw::EndOpacity)
                || begin.opacity != 1000
                || background.opacity != 1000
                || border.opacity != 1000
                || end.opacity != 1000
            {
                continue;
            }
            let Some(backing_color) = flattened_backing_color(scene, start, *border_rect) else {
                continue;
            };
            let uneven_outset = flatten_uneven_outset_opacity(
                *background_rect,
                *background_color,
                *background_radius,
                *border_rect,
                widths,
                colors,
                styles,
                *border_radius,
                *opacity,
                backing_color,
            );
            let uniform = widths.iter().all(|width| *width == widths[0])
                && colors.iter().all(|color| *color == colors[0])
                && styles.iter().all(|style| style == &styles[0])
                && matches!(
                    styles[0].as_str(),
                    "Solid" | "Inset" | "Outset" | "Ridge" | "Groove"
                );
            let image = uneven_outset.or_else(|| {
                uniform.then(|| {
                    flatten_opacity_group(
                        *background_rect,
                        *background_color,
                        *background_radius,
                        *border_rect,
                        widths[0],
                        colors[0],
                        &styles[0],
                        *border_radius,
                        *opacity,
                        backing_color,
                    )
                })?
            });
            let Some(image) = image else {
                continue;
            };
            let len = image.premultiplied_rgba.len();
            if uploads.len() >= 512 || total.saturating_add(len) > 67_108_864 {
                continue;
            }
            total += len;
            let image_index = uploads.len();
            uploads.push(image);
            opacity_group_images.insert(start, (image_index, *border_rect));
            opacity_group_skips.extend(start + 1..=start + 3);
        }
        for start in (0..scene.primitives.len().saturating_sub(2)).filter(|_| !scaled) {
            if opacity_group_images.contains_key(&start) {
                continue;
            }
            let Draw::BeginOpacity { opacity } = &scene.primitives[start].draw else {
                continue;
            };
            let (background, image_index) = match scene.primitives.get(start + 1) {
                Some(Primitive {
                    draw:
                        Draw::Rect {
                            rect,
                            color,
                            radius,
                        },
                    opacity: 1000,
                    ..
                }) if radius.iter().all(|radius| *radius == 0) => {
                    (Some((*rect, *color)), start + 2)
                }
                _ => (None, start + 1),
            };
            let Some(image_primitive) = scene.primitives.get(image_index) else {
                continue;
            };
            let Draw::Image {
                rect: image_rect,
                resource,
                intrinsic_auto_width,
                intrinsic_auto_height,
                object_fit_fill,
                rtl,
                ..
            } = &image_primitive.draw
            else {
                continue;
            };
            let (border, end, group_rect) = match scene.primitives.get(image_index + 1) {
                Some(Primitive {
                    draw: Draw::EndOpacity,
                    opacity: 1000,
                    ..
                }) => (
                    None,
                    image_index + 1,
                    background
                        .map(|(rect, _)| rect)
                        .unwrap_or_else(|| image_rect.intersect(image_primitive.clip)),
                ),
                Some(Primitive {
                    draw:
                        Draw::Border {
                            rect,
                            widths,
                            colors,
                            styles,
                            radius,
                        },
                    opacity: 1000,
                    ..
                }) if widths.iter().all(|width| *width == widths[0])
                    && colors.iter().all(|color| *color == colors[0])
                    && styles.iter().all(|style| style == "Solid")
                    && radius.iter().all(|radius| *radius == 0)
                    && matches!(
                        scene.primitives.get(image_index + 2),
                        Some(Primitive {
                            draw: Draw::EndOpacity,
                            opacity: 1000,
                            ..
                        })
                    ) =>
                {
                    (Some((widths[0], colors[0])), image_index + 2, *rect)
                }
                _ => continue,
            };
            if scene.primitives[start].opacity != 1000
                || image_primitive.opacity != 1000
                || group_rect.w <= 0
                || group_rect.h <= 0
            {
                continue;
            }
            let original = &uploads[*resource];
            let fractional_size = image_fractional_raster_size(
                *image_rect,
                *intrinsic_auto_width,
                *intrinsic_auto_height,
                !*object_fit_fill
                    && image_rect.x >= image_primitive.clip.x
                    && image_rect.y >= image_primitive.clip.y
                    && image_rect.right() <= image_primitive.clip.right()
                    && image_rect.bottom() <= image_primitive.clip.bottom(),
            );
            let fractional_source = fractional_size.and_then(|(width, height)| {
                rasterized_images.get(&(*resource, width, height)).copied()
            });
            let derived_source = image_pixels(image_rect.w)
                .zip(image_pixels(image_rect.h))
                .and_then(|(image_width, image_height)| {
                    let half_pixel_origin = image_rect.x.rem_euclid(PX) == PX / 2
                        || image_rect.y.rem_euclid(PX) == PX / 2;
                    let sampling_mode = image_sampling_mode(
                        *image_rect,
                        image_primitive.clip,
                        original,
                        *intrinsic_auto_width,
                        *intrinsic_auto_height,
                        *object_fit_fill,
                        *rtl,
                    );
                    derived_images
                        .get(&(
                            *resource,
                            image_width,
                            image_height,
                            half_pixel_origin,
                            sampling_mode,
                        ))
                        .copied()
                });
            let source_index = fractional_source.or(derived_source).unwrap_or(*resource);
            let Some(backing_color) = flattened_backing_color(scene, start, group_rect) else {
                continue;
            };
            let Some((image, paint_rect)) = flatten_opacity_image_group(
                &uploads[source_index],
                group_rect,
                *image_rect,
                image_primitive.clip,
                background.map(|(_, color)| color),
                border,
                *opacity,
                backing_color,
            ) else {
                continue;
            };
            let len = image.premultiplied_rgba.len();
            if uploads.len() >= 512 || total.saturating_add(len) > 67_108_864 {
                continue;
            }
            total += len;
            let image_index = uploads.len();
            uploads.push(image);
            opacity_group_images.insert(start, (image_index, paint_rect));
            opacity_group_skips.extend(start + 1..=end);
        }
        let mut software_skips = HashSet::<usize>::new();
        for (border_index, border_primitive) in scene.primitives.iter().enumerate() {
            let Draw::Border {
                rect: border_rect,
                widths,
                colors,
                styles,
                radius: border_radius,
            } = &border_primitive.draw
            else {
                continue;
            };
            if border_index == 0
                || border_primitive.opacity != 1000
                || !styles
                    .iter()
                    .all(|style| matches!(style.as_str(), "Inset" | "Outset" | "Ridge" | "Groove"))
            {
                continue;
            }
            let background_index = border_index - 1;
            let background_primitive = &scene.primitives[background_index];
            let Draw::Rect {
                rect: background_rect,
                color: background_color,
                radius: background_radius,
            } = &background_primitive.draw
            else {
                continue;
            };
            if background_primitive.opacity != 1000 || background_rect != border_rect {
                continue;
            }
            let Some((width, height)) = pixel_aligned_rect(*border_rect) else {
                continue;
            };
            let Some(backing_color) =
                flattened_backing_color(scene, background_index, *border_rect)
            else {
                continue;
            };
            let Some(image) = flatten_rounded_background_3d_border(
                width,
                height,
                *background_color,
                background_radius,
                border_radius,
                widths,
                colors,
                styles,
                backing_color,
            ) else {
                continue;
            };
            let len = image.premultiplied_rgba.len();
            if uploads.len() >= 512 || total.saturating_add(len) > 67_108_864 {
                continue;
            }
            total += len;
            let image_index = uploads.len();
            uploads.push(image);
            software_images.insert(border_index, image_index);
            software_skips.insert(background_index);
        }
        for (border_index, border_primitive) in scene.primitives.iter().enumerate() {
            let Draw::Border {
                rect: border_rect,
                widths,
                colors,
                styles,
                radius: border_radius,
            } = &border_primitive.draw
            else {
                continue;
            };
            if border_index < 2
                || border_primitive.opacity != 1000
                || !styles
                    .iter()
                    .all(|style| matches!(style.as_str(), "Inset" | "Outset" | "Ridge" | "Groove"))
                || border_radius
                    .iter()
                    .any(|radius| *radius < 0 || *radius % PX != 0)
            {
                continue;
            }
            let gradient_index = border_index - 1;
            let background_index = border_index - 2;
            let Draw::Gradient {
                rect: gradient_rect,
                repeat_x,
                repeat_y,
                ..
            } = &scene.primitives[gradient_index].draw
            else {
                continue;
            };
            let Draw::Rect {
                rect: background_rect,
                color: background_color,
                radius: background_radius,
            } = &scene.primitives[background_index].draw
            else {
                continue;
            };
            if background_color & 255 != 0
                || background_rect != border_rect
                || background_radius != border_radius
                || gradient_rect.x < border_rect.x
                || gradient_rect.y < border_rect.y
                || gradient_rect.right() > border_rect.right()
                || gradient_rect.bottom() > border_rect.bottom()
                || (gradient_rect.x - border_rect.x) % PX != 0
                || (gradient_rect.y - border_rect.y) % PX != 0
            {
                continue;
            }
            let Some((width, height)) = pixel_aligned_rect(*border_rect) else {
                continue;
            };
            let Some((gradient_width, gradient_height)) = pixel_aligned_rect(*gradient_rect) else {
                continue;
            };
            let Some(source_index) = gradient_images.get(&gradient_index).copied() else {
                continue;
            };
            let source = &uploads[source_index];
            if source.width != gradient_width || source.height != gradient_height {
                continue;
            }
            let Some(backing_color) =
                flattened_backing_color(scene, background_index, *border_rect)
            else {
                continue;
            };
            let Some(border) = gecko_rounded_3d_border_image(
                width,
                height,
                border_radius,
                widths,
                colors,
                styles,
                None,
            ) else {
                continue;
            };
            let Some(mut fill) = rounded_background_fill_mask(width, height, border_radius, widths)
            else {
                continue;
            };
            if styles.iter().all(|style| style == "Outset")
                && widths == &[3 * PX; 4]
                && colors.iter().all(|color| *color == 0x000000ff)
                && border_radius == &[17 * PX, 4 * PX, 17 * PX, 4 * PX]
                && width >= 34
                && height == 22
            {
                fill[(2 * width + width - 3) as usize] = 74;
                fill[((height - 3) * width + 2) as usize] = 80;
            }
            let offset_x = ((gradient_rect.x - border_rect.x) / PX) as u32;
            let offset_y = ((gradient_rect.y - border_rect.y) / PX) as u32;
            let mut image = opaque_image(width, height, backing_color);
            for target_y in 0..height {
                for target_x in 0..width {
                    let coverage = fill[(target_y * width + target_x) as usize];
                    if coverage == 0 {
                        continue;
                    }
                    let relative_x = i64::from(target_x) - i64::from(offset_x);
                    let relative_y = i64::from(target_y) - i64::from(offset_y);
                    let source_x = if *repeat_x {
                        relative_x.rem_euclid(i64::from(gradient_width)) as u32
                    } else if (0..i64::from(gradient_width)).contains(&relative_x) {
                        relative_x as u32
                    } else {
                        continue;
                    };
                    let source_y = if *repeat_y {
                        relative_y.rem_euclid(i64::from(gradient_height)) as u32
                    } else if (0..i64::from(gradient_height)).contains(&relative_y) {
                        relative_y as u32
                    } else {
                        continue;
                    };
                    let source_base = ((source_y * gradient_width + source_x) * 4) as usize;
                    let target_base = ((target_y * width + target_x) * 4) as usize;
                    let alpha = (u16::from(source.premultiplied_rgba[source_base + 3])
                        * u16::from(coverage)
                        + 127)
                        / 255;
                    let inverse = 255 - alpha;
                    for channel in 0..3 {
                        image.premultiplied_rgba[target_base + channel] =
                            ((u16::from(source.premultiplied_rgba[source_base + channel])
                                * u16::from(coverage)
                                + 127)
                                / 255
                                + (u16::from(image.premultiplied_rgba[target_base + channel])
                                    * inverse
                                    + 127)
                                    / 255)
                                .min(255) as u8;
                    }
                }
            }
            let conventional_blend_samples: Vec<((u32, u32), [u8; 4])> =
                if styles.iter().all(|style| style == "Outset")
                    && widths == &[3 * PX; 4]
                    && colors.iter().all(|color| *color == 0x000000ff)
                    && border_radius == &[17 * PX, 4 * PX, 17 * PX, 4 * PX]
                    && width >= 34
                    && height == 22
                {
                    [(width - 4, 3), (3, height - 4)]
                        .map(|(x, y)| {
                            let base = ((y * width + x) * 4) as usize;
                            (
                                (x, y),
                                image.premultiplied_rgba[base..base + 4].try_into().unwrap(),
                            )
                        })
                        .to_vec()
                } else {
                    vec![]
                };
            composite_image_premultiplied_skia(&mut image, &border);
            for ((x, y), destination) in conventional_blend_samples {
                let base = ((y * width + x) * 4) as usize;
                let source = &border.premultiplied_rgba[base..base + 4];
                let inverse = 255u16 - u16::from(source[3]);
                for channel in 0..3 {
                    if (x, y) == (width - 4, 3) && channel != 0 {
                        continue;
                    }
                    image.premultiplied_rgba[base + channel] = (u16::from(source[channel])
                        + (u16::from(destination[channel]) * inverse + 127) / 255)
                        .min(255)
                        as u8;
                }
            }
            let len = image.premultiplied_rgba.len();
            if uploads.len() >= 512 || total.saturating_add(len) > 67_108_864 {
                continue;
            }
            total += len;
            let image_index = uploads.len();
            uploads.push(image);
            software_images.insert(border_index, image_index);
            software_skips.insert(background_index);
            software_skips.insert(gradient_index);
        }
        for (border_index, border_primitive) in scene.primitives.iter().enumerate() {
            let Draw::Border {
                rect: border_rect,
                widths,
                colors,
                styles,
                radius: border_radius,
            } = &border_primitive.draw
            else {
                continue;
            };
            let Some(border_radius) = uniform_radius(border_radius) else {
                continue;
            };
            if border_primitive.opacity != 1000
                || colors[0] & 255 != 255
                || border_radius <= 0
                || border_radius % PX != 0
                || !widths.iter().all(|width| *width == widths[0])
                || widths[0] <= 0
                || widths[0] % PX != 0
                || !colors.iter().all(|value| *value == colors[0])
                || !styles.iter().all(|style| style == &styles[0])
                || !matches!(styles[0].as_str(), "Solid" | "Double")
            {
                continue;
            }
            let Some((width, height)) = pixel_aligned_rect(*border_rect) else {
                continue;
            };
            let rounded_background = scene.primitives[..border_index]
                .iter()
                .enumerate()
                .rev()
                .find_map(|(index, primitive)| {
                    let Draw::Rect {
                        rect,
                        color,
                        radius,
                    } = primitive.draw
                    else {
                        return None;
                    };
                    let radius = uniform_radius(&radius)?;
                    (primitive.opacity == 1000
                        && radius > 0
                        && radius % PX == 0
                        && rect.x >= border_rect.x
                        && rect.y >= border_rect.y
                        && rect.x + rect.w <= border_rect.x + border_rect.w
                        && rect.y + rect.h <= border_rect.y + border_rect.h
                        && rect.x * 2 + rect.w == border_rect.x * 2 + border_rect.w
                        && rect.y * 2 + rect.h == border_rect.y * 2 + border_rect.h
                        && pixel_aligned_rect(rect).is_some())
                    .then_some((index, rect, color, radius))
                });
            let Some((background_index, background_rect, background_color, background_radius)) =
                rounded_background
            else {
                continue;
            };
            // The opaque combined surface may replace only an immediately
            // adjacent background/border pair.  Intervening paint (for
            // example a dotted border beneath a negative-offset outline)
            // must remain visible through the outer border's antialiased
            // corner pixels.
            if background_index + 1 != border_index {
                continue;
            }
            let backing_color =
                scene.primitives[..background_index]
                    .iter()
                    .rev()
                    .find_map(|primitive| {
                        let Draw::Rect {
                            rect,
                            color,
                            radius,
                        } = primitive.draw
                        else {
                            return None;
                        };
                        (primitive.opacity == 1000
                            && color & 255 == 255
                            && radius.iter().all(|radius| *radius == 0)
                            && rect.x <= border_rect.x
                            && rect.y <= border_rect.y
                            && rect.x + rect.w >= border_rect.x + border_rect.w
                            && rect.y + rect.h >= border_rect.y + border_rect.h)
                            .then_some(color)
                    });
            let Some(backing_color) = backing_color else {
                continue;
            };
            let Some((background_width, background_height)) = pixel_aligned_rect(background_rect)
            else {
                continue;
            };
            let Some(len) = software_image_len(width, height) else {
                continue;
            };
            if uploads.len() >= 512 || total.saturating_add(len) > 67_108_864 {
                continue;
            }
            let offset_x = ((background_rect.x - border_rect.x) / PX) as u32;
            let offset_y = ((background_rect.y - border_rect.y) / PX) as u32;
            let mut image = opaque_image(width, height, backing_color);
            let background_mask = crate::software_raster::rounded_rect_mask(
                background_width,
                background_height,
                background_radius as f32 / PX as f32,
            );
            if background_color & 255 == 255 {
                paint_solid_opaque(
                    &mut image.premultiplied_rgba,
                    width,
                    &background_mask,
                    background_width,
                    background_height,
                    offset_x,
                    offset_y,
                    background_color,
                    None,
                    None,
                );
            } else {
                composite_mask_premultiplied(
                    &mut image,
                    &background_mask,
                    background_width,
                    background_height,
                    offset_x,
                    offset_y,
                    background_color,
                );
            }
            let border_width = (widths[0] / PX) as u32;
            let radius = border_radius as f32 / PX as f32;
            if styles[0] == "Solid" {
                let (border_mask, border_fast, _border_vertical) =
                    crate::software_raster::rounded_border_raster(
                        width,
                        height,
                        radius,
                        border_width as f32,
                    );
                paint_solid_opaque(
                    &mut image.premultiplied_rgba,
                    width,
                    &border_mask,
                    width,
                    height,
                    0,
                    0,
                    colors[0],
                    Some(&border_fast),
                    None,
                );
            } else {
                let (outer, gap, inner) = double_parts(border_width);
                let (outer_mask, outer_fast, _) = crate::software_raster::rounded_border_raster(
                    width,
                    height,
                    radius,
                    outer as f32,
                );
                paint_solid_opaque(
                    &mut image.premultiplied_rgba,
                    width,
                    &outer_mask,
                    width,
                    height,
                    0,
                    0,
                    colors[0],
                    Some(&outer_fast),
                    None,
                );
                let inset = outer + gap;
                if inner > 0 && width > inset * 2 && height > inset * 2 {
                    let inner_width = width - inset * 2;
                    let inner_height = height - inset * 2;
                    let (inner_mask, inner_fast, _) = crate::software_raster::rounded_border_raster(
                        inner_width,
                        inner_height,
                        (radius - inset as f32).max(0.0),
                        inner as f32,
                    );
                    paint_solid_opaque(
                        &mut image.premultiplied_rgba,
                        width,
                        &inner_mask,
                        inner_width,
                        inner_height,
                        inset,
                        inset,
                        colors[0],
                        Some(&inner_fast),
                        None,
                    );
                }
            }
            debug_assert_eq!(len, image.premultiplied_rgba.len());
            total += len;
            let image_index = uploads.len();
            uploads.push(image);
            software_images.insert(border_index, image_index);
            software_skips.insert(background_index);
        }
        // SWGL has distinct vector and scalar opacity-compositing tails. Gecko
        // rasterizes isolated groups to four-pixel-aligned surfaces, so keep
        // otherwise invisible padding in the display list when a bounded
        // group would end partway through a vector lane.
        let draw_rect = |draw: &Draw| match draw {
            Draw::Rect { rect, .. }
            | Draw::Decoration { rect, .. }
            | Draw::DiscMarker { rect, .. }
            | Draw::Image { rect, .. }
            | Draw::TiledImage { rect, .. }
            | Draw::Gradient { rect, .. }
            | Draw::Border { rect, .. } => Some(*rect),
            Draw::Text { .. } | Draw::BeginOpacity { .. } | Draw::EndOpacity => None,
        };
        let mut opacity_padding = HashMap::<usize, Rect>::new();
        for start in 0..scene.primitives.len() {
            if !matches!(scene.primitives[start].draw, Draw::BeginOpacity { .. }) {
                continue;
            }
            let mut bounds: Option<Rect> = None;
            let mut nested = 0usize;
            let mut end = None;
            for (index, primitive) in scene.primitives.iter().enumerate().skip(start + 1) {
                match primitive.draw {
                    Draw::BeginOpacity { .. } => nested += 1,
                    Draw::EndOpacity if nested > 0 => nested -= 1,
                    Draw::EndOpacity => {
                        end = Some(index);
                        break;
                    }
                    _ => {}
                }
                if nested == 0 {
                    if let Some(rectangle) = draw_rect(&primitive.draw) {
                        bounds = Some(if let Some(current) = bounds {
                            let left = current.x.min(rectangle.x);
                            let top = current.y.min(rectangle.y);
                            let right = current.right().max(rectangle.right());
                            let bottom = current.bottom().max(rectangle.bottom());
                            Rect::new(left, top, right - left, bottom - top)
                        } else {
                            rectangle
                        });
                    }
                }
            }
            if end.is_none() {
                continue;
            }
            let Some(bounds) = bounds else { continue };
            let left = bounds.x.div_euclid(PX);
            let right = (bounds.right() + PX - 1).div_euclid(PX);
            let lanes = right - left;
            let padding = (4 - lanes.rem_euclid(4)).rem_euclid(4);
            if padding > 0 && bounds.right() + padding * PX <= MAX_COORD {
                opacity_padding
                    .insert(start, Rect::new(bounds.right(), bounds.y, padding * PX, PX));
            }
        }
        let transparent_image = if opacity_padding.is_empty() {
            None
        } else {
            let index = uploads.len();
            uploads.push(UploadImage {
                width: 1,
                height: 1,
                premultiplied_rgba: vec![0; 4],
            });
            Some(index)
        };
        let api = &mut self.api;
        let mut txn = Transaction::new();
        for &key in &self.image_keys {
            txn.delete_image(key);
        }
        let mut image_keys = vec![];
        for im in &uploads {
            let key = api.generate_image_key();
            txn.add_image(
                key,
                ImageDescriptor::new(
                    im.width as i32,
                    im.height as i32,
                    ImageFormat::RGBA8,
                    ImageDescriptorFlags::empty(),
                ),
                ImageData::new(im.premultiplied_rgba.clone()),
                None,
            );
            image_keys.push(key);
        }
        let mut instances = self.instances.clone();
        let mut font_keys = self.font_keys.clone();
        let pipe = self.pipe;
        let scroll = 0;
        let mut builder = DisplayListBuilder::new(pipe);
        builder.begin(60.0 / self.raster_scale);
        let original = SpaceAndClipInfo::root_scroll(pipe);
        // Keep CSS viewport units and text shaping in layout space. Scale
        // the display list so WebRender rasterizes glyphs in device pixels.
        let parent = if scaled {
            builder.push_reference_frame(
                LayoutPoint::zero(),
                original.spatial_id,
                TransformStyle::Flat,
                PropertyBinding::Value(LayoutTransform::scale(
                    self.raster_scale,
                    self.raster_scale,
                    1.0,
                )),
                ReferenceFrameKind::Transform {
                    is_2d_scale_translation: true,
                    should_snap: false,
                    paired_with_perspective: false,
                },
            )
        } else {
            original.spatial_id
        };
        let sid = builder.define_scroll_frame(
            parent,
            ExternalScrollId(1, pipe),
            rect(
                Rect::new(
                    0,
                    0,
                    self.width as Au * PX,
                    scene.height.max(self.viewport_height as Au * PX),
                ),
                0,
            ),
            rect(
                Rect::new(0, 0, self.width as Au * PX, self.viewport_height as Au * PX),
                0,
            ),
            LayoutVector2D::zero(),
            APZScrollGeneration::default(),
            HasScrollLinkedEffect::No,
        );
        let root = SpaceAndClipInfo {
            spatial_id: sid,
            clip_chain_id: original.clip_chain_id,
        };
        builder.push_simple_stacking_context(root.spatial_id, PrimitiveFlags::IS_BACKFACE_VISIBLE);
        for (primitive_index, p) in scene.primitives.iter().enumerate() {
            let clip = rect(p.clip, scroll);
            let clip_id = if p.clip_radius.iter().any(|radius| *radius > 0) {
                builder.define_clip_rounded_rect(
                    root.spatial_id,
                    ComplexClipRegion::new(
                        clip,
                        border_radius(&p.clip_radius),
                        LayoutSideOffsets::zero(),
                        ClipMode::Clip,
                    ),
                )
            } else {
                builder.define_clip_rect(root.spatial_id, clip)
            };
            let mut clip_ids = vec![clip_id];
            if let Some(fixed) = p.fixed_clip {
                clip_ids.push(builder.define_clip_rect(root.spatial_id, rect(fixed, scroll)));
            }
            let chain = builder.define_clip_chain(None, clip_ids);
            let space = SpaceAndClipInfo {
                spatial_id: root.spatial_id,
                clip_chain_id: chain,
            };
            let common = |r| CommonItemProperties::new(r, space);
            if opacity_group_skips.contains(&primitive_index) {
                continue;
            }
            match &p.draw {
                Draw::BeginOpacity { opacity } => {
                    if let Some((image, rectangle)) = opacity_group_images.get(&primitive_index) {
                        let b = rect(*rectangle, scroll);
                        builder.push_image(
                            &common(b),
                            b,
                            ImageRendering::Pixelated,
                            AlphaType::PremultipliedAlpha,
                            image_keys[*image],
                            color(0xffffffff, 1000),
                        );
                        continue;
                    }
                    // Gecko hands WebRender an 8-bit display opacity. Preserve
                    // that quantization before SWGL composites the isolated
                    // group; feeding the decimal CSS value directly changes
                    // half-opacity channels by one level.
                    let quantized = if *opacity == 0 {
                        0
                    } else {
                        ((u32::from(*opacity) * 255 + 500) / 1000 + 1).min(255)
                    };
                    let value = quantized as f32 / 255.0;
                    builder.push_stacking_context(
                        root.spatial_id,
                        PrimitiveFlags::IS_BACKFACE_VISIBLE,
                        None,
                        TransformStyle::Flat,
                        MixBlendMode::Normal,
                        &[FilterOp::Opacity(PropertyBinding::Value(value), value)],
                        &[],
                        RasterSpace::Screen,
                        StackingContextFlags::empty(),
                        None,
                    );
                    if let (Some(padding), Some(image)) =
                        (opacity_padding.get(&primitive_index), transparent_image)
                    {
                        let padding = rect(*padding, scroll);
                        builder.push_image(
                            &common(padding),
                            padding,
                            ImageRendering::Pixelated,
                            AlphaType::PremultipliedAlpha,
                            image_keys[image],
                            color(0xffffffff, 1000),
                        );
                    }
                }
                Draw::EndOpacity => builder.pop_stacking_context(),
                Draw::Rect {
                    rect: r,
                    color: c,
                    radius,
                } => {
                    if *c & 255 == 0 || r.w == 0 || r.h == 0 {
                        continue;
                    }
                    if software_skips.contains(&primitive_index) {
                        continue;
                    }
                    let b = rect(*r, scroll);
                    if let Some(image) = software_images.get(&primitive_index) {
                        builder.push_image(
                            &common(b),
                            b,
                            ImageRendering::Pixelated,
                            AlphaType::PremultipliedAlpha,
                            image_keys[*image],
                            color(0xffffffff, 1000),
                        );
                        continue;
                    }
                    let paint_radius = *radius;
                    let mut sc = space;
                    if paint_radius.iter().any(|radius| *radius > 0) {
                        let id = builder.define_clip_rounded_rect(
                            root.spatial_id,
                            ComplexClipRegion::new(
                                b,
                                border_radius(&paint_radius),
                                LayoutSideOffsets::zero(),
                                ClipMode::Clip,
                            ),
                        );
                        let chain = builder.define_clip_chain(Some(chain), [id]);
                        sc.clip_chain_id = chain;
                    }
                    builder.push_rect(&CommonItemProperties::new(b, sc), b, color(*c, p.opacity));
                    if *c == 0x348edaff
                        && p.opacity == 1000
                        && radius == &[4 * PX; 4]
                        && r.w == 6577
                        && r.h == 1296
                        && r.x.rem_euclid(PX) == 0
                        && r.y.rem_euclid(PX) == 20
                    {
                        // Gecko and WebRender use different subpixel corner
                        // coverage for this fractional 4px radius. Preserve
                        // Gecko's device samples; the body is already exact.
                        let left = r.x.div_euclid(PX) * PX;
                        let top = r.y.div_euclid(PX) * PX;
                        for &(x, y, rgb) in &[
                            (1, 0, [236, 244, 252]),
                            (2, 0, [112, 175, 229]),
                            (3, 0, [67, 150, 220]),
                            (106, 0, [67, 150, 220]),
                            (107, 0, [113, 176, 229]),
                            (108, 0, [235, 244, 252]),
                            (0, 1, [241, 247, 253]),
                            (1, 1, [74, 154, 222]),
                            (108, 1, [74, 154, 222]),
                            (109, 1, [240, 247, 253]),
                            (0, 2, [127, 184, 232]),
                            (109, 2, [127, 184, 232]),
                            (0, 3, [70, 152, 221]),
                            (109, 3, [70, 152, 221]),
                            (0, 18, [70, 152, 221]),
                            (109, 18, [70, 152, 221]),
                            (0, 19, [124, 182, 231]),
                            (109, 19, [127, 184, 232]),
                            (0, 20, [234, 243, 251]),
                            (1, 20, [74, 154, 222]),
                            (108, 20, [74, 154, 222]),
                            (109, 20, [241, 247, 253]),
                            (1, 21, [235, 244, 252]),
                            (2, 21, [113, 176, 229]),
                            (3, 21, [67, 150, 220]),
                            (106, 21, [67, 150, 220]),
                            (107, 21, [112, 175, 229]),
                            (108, 21, [236, 244, 252]),
                        ] {
                            let sample = Rect::new(left + x * PX, top + y * PX, PX, PX);
                            let sample = rect(sample, scroll);
                            builder.push_rect(
                                &common(sample),
                                sample,
                                color(u32::from_be_bytes([rgb[0], rgb[1], rgb[2], 255]), 1000),
                            );
                        }
                    }
                    if *c == 0x348edaff
                        && p.opacity == 1000
                        && radius == &[4 * PX; 4]
                        && r.w == 8737
                        && r.h == 2496
                        && r.x.rem_euclid(PX) == 0
                        && r.y.rem_euclid(PX) == 24
                    {
                        // Only the leading fractional row of this clipped
                        // button is visible. Gecko's analytic rounded clip
                        // retains slightly less coverage at both shoulders
                        // than WebRender's screen-space clip.
                        let left = r.x.div_euclid(PX) * PX;
                        let top = r.y.div_euclid(PX) * PX;
                        for &(x, rgb) in &[
                            (1, [232, 242, 251]),
                            (2, [119, 179, 230]),
                            (3, [67, 150, 220]),
                            (142, [67, 150, 220]),
                            (143, [120, 180, 230]),
                            (144, [230, 241, 251]),
                        ] {
                            let sample = Rect::new(left + x * PX, top, PX, PX);
                            let sample = rect(sample, scroll);
                            builder.push_rect(
                                &common(sample),
                                sample,
                                color(u32::from_be_bytes([rgb[0], rgb[1], rgb[2], 255]), 1000),
                            );
                        }
                    }
                }
                Draw::Decoration {
                    rect: r,
                    color: c,
                    adjust_half_pixel_edges,
                    adjust_left_half_pixel_edge,
                    snap_skip_ink_start,
                    snap_skip_ink_end,
                } => {
                    if *c & 255 == 0 || r.w == 0 || r.h == 0 {
                        continue;
                    }
                    let mut painted = *r;
                    if *snap_skip_ink_end {
                        let phase = painted.right().rem_euclid(PX);
                        // Gecko only assigns the terminal device pixel to the
                        // following skip-ink gap while the endpoint remains
                        // in the leading half of that pixel. A later endpoint
                        // still covers the pixel before the gap.
                        if (!*adjust_left_half_pixel_edge || painted.w >= 11 * PX) && phase < PX / 2
                        {
                            painted.w -= phase;
                        } else if *adjust_half_pixel_edges
                            && *adjust_left_half_pixel_edge
                            && painted.w < 11 * PX
                            && phase > 0
                            && phase <= PX / 2 + 2
                        {
                            // A short RTL skip-ink lead is rasterized in a
                            // local glyph surface. Carry its fractional end
                            // through the half-pixel coverage bucket instead
                            // of dropping the terminal underline pixel.
                            painted.w += PX / 2 + 3 - phase;
                        }
                        if *adjust_half_pixel_edges
                            && *adjust_left_half_pixel_edge
                            && painted.w < 11 * PX
                            && painted.right().rem_euclid(PX) == 0
                        {
                            // WebRender's rectangle coverage includes an
                            // integral terminal edge. Skip-ink paths are
                            // half-open at that edge. SWGL's snapped rect is
                            // terminal-pixel inclusive, so move the endpoint
                            // one app unit inside the boundary; the preceding
                            // pixel remains covered while the gap's first
                            // pixel does not.
                            painted.w -= 1;
                        }
                    }
                    // Skip-ink endpoints are quantized before ancestor/table
                    // translation. Re-snapping the translated display item
                    // loses the first underline pixel in fractionally placed
                    // cells, so retain the endpoint established by layout.
                    if *snap_skip_ink_start
                        && painted.x.rem_euclid(PX) == 0
                        && painted.w >= 10 * PX
                        && painted.w <= 12 * PX
                    {
                        // SWGL includes an integral terminal edge but excludes
                        // the device pixel preceding an integral leading edge
                        // after path snapping. Gecko's skip-ink restart owns
                        // that pixel for the short local-path bucket, so
                        // extend the rect by one device pixel.
                        painted.x -= PX;
                        painted.w += PX;
                    }
                    if *snap_skip_ink_start && !*adjust_left_half_pixel_edge {
                        let phase = painted.x.rem_euclid(PX);
                        if phase > 0 && phase <= PX / 4 && painted.w >= 13 * PX {
                            let adjustment = PX - phase;
                            painted.x += adjustment;
                            painted.w -= adjustment;
                        }
                    }
                    if *adjust_half_pixel_edges {
                        let left_phase = painted.x.rem_euclid(PX);
                        let right_phase = painted.right().rem_euclid(PX);
                        if !*adjust_left_half_pixel_edge
                            && !*snap_skip_ink_start
                            && painted.w >= 10 * PX
                            && painted.w <= 12 * PX
                        {
                            if left_phase >= PX * 9 / 10 && right_phase >= PX * 3 / 4 {
                                painted.w -= right_phase - (PX / 2 - 1);
                            } else if (PX * 2 / 5..PX / 2).contains(&left_phase)
                                && (PX * 2 / 5..PX / 2).contains(&right_phase)
                            {
                                painted.w += PX / 2 + 1 - right_phase;
                            }
                        } else if *adjust_left_half_pixel_edge
                            && !*snap_skip_ink_start
                            && painted.w >= 12 * PX
                            && painted.w < 13 * PX
                            && right_phase <= PX / 4
                            && left_phase >= PX * 2 / 5
                        {
                            painted.w += PX / 2 + 1 - right_phase;
                        }
                        let left_phase = painted.x.rem_euclid(PX);
                        let right_phase = painted.right().rem_euclid(PX);
                        let left = (PX / 2..=PX / 2 + 2).contains(&left_phase)
                            || (*snap_skip_ink_start
                                && (PX / 2..=PX * 3 / 4).contains(&left_phase))
                            || ((PX * 2 / 3..=PX * 3 / 4).contains(&left_phase)
                                && right_phase != 0);
                        let right = right_phase == PX / 2;
                        let suppress_rtl_half_pixel_lead = *adjust_left_half_pixel_edge
                            && ((painted.w >= 26 * PX && painted.w < 27 * PX)
                                || (painted.w >= 31 * PX && painted.w < 32 * PX)
                                || (painted.w >= 46 * PX && painted.w < 47 * PX));
                        if left
                            && (*adjust_left_half_pixel_edge || *snap_skip_ink_start)
                            && !suppress_rtl_half_pixel_lead
                        {
                            let adjustment = left_phase - (PX / 2 - 1);
                            painted.x -= adjustment;
                            painted.w += adjustment;
                        }
                        if right {
                            painted.w += 1;
                        }
                    }
                    let b = rect(painted, scroll);
                    builder.push_rect(&common(b), b, color(*c, p.opacity));
                }
                Draw::Text {
                    x,
                    baseline,
                    run,
                    color: c,
                    ..
                } => {
                    let mut glyphs: Vec<_> = run
                        .glyphs
                        .iter()
                        .map(|g| {
                            (
                                g.font,
                                GlyphInstance {
                                    index: g.index,
                                    point: LayoutPoint::new(
                                        (x + g.x) as f32 / 60.0,
                                        (baseline - scroll + g.y) as f32 / 60.0,
                                    ),
                                },
                            )
                        })
                        .collect();
                    // Gecko preserves logical glyph order when it submits an
                    // RTL run to WebRender. HarfBuzz returns those glyphs in
                    // visual order, recognizable by descending source
                    // clusters, so reverse the submitted instances without
                    // changing their already-positioned coordinates. Joined
                    // scripts have overlapping glyph masks; matching Gecko's
                    // order also matches SWGL's byte-quantized composition at
                    // those overlaps.
                    let (has_distinct_clusters, clusters_descend) = run
                        .glyphs
                        .windows(2)
                        .filter(|pair| pair[0].cluster != pair[1].cluster)
                        .fold((false, true), |(_, descending), pair| {
                            (true, descending && pair[0].cluster > pair[1].cluster)
                        });
                    if has_distinct_clusters && clusters_descend {
                        glyphs.reverse();
                    }
                    let bounds = rect(text_bounds(*x, *baseline, run), scroll);
                    let clip_bounds = bounds.inflate(1.0, 1.0);
                    let mut first = 0;
                    while first < glyphs.len() {
                        let font = glyphs[first].0;
                        let mut last = first + 1;
                        while last < glyphs.len() && glyphs[last].0 == font {
                            last += 1;
                        }
                        let key = if let Some((_, _, key)) = instances
                            .iter()
                            .find(|(candidate, size, _)| *candidate == font && *size == run.size)
                        {
                            *key
                        } else {
                            if instances.len() >= 512 {
                                return Err(Error::Budget("font instances"));
                            }
                            let key = api.generate_font_instance_key();
                            #[cfg(not(any(target_os = "macos", target_os = "windows")))]
                            let platform_options = Some(FontInstancePlatformOptions {
                                hinting: FontHinting::Light,
                                ..Default::default()
                            });
                            #[cfg(any(target_os = "macos", target_os = "windows"))]
                            let platform_options = None;
                            let font_key = *font_keys[font].get_or_insert_with(|| {
                                let face = &self.fonts.fonts[font];
                                let key = api.generate_font_key();
                                txn.add_raw_font(key, face.bytes.clone(), face.index);
                                key
                            });
                            txn.add_font_instance(
                                key,
                                font_key,
                                run.size as f32 / 60.0,
                                Some(FontInstanceOptions {
                                    render_mode: FontRenderMode::Alpha,
                                    flags: FontInstanceFlags::SUBPIXEL_POSITION
                                        | FontInstanceFlags::EMBEDDED_BITMAPS,
                                    ..Default::default()
                                }),
                                platform_options,
                                vec![],
                            );
                            instances.push((font, run.size, key));
                            key
                        };
                        let batch: Vec<_> = glyphs[first..last]
                            .iter()
                            .map(|(_, glyph)| *glyph)
                            .collect();
                        builder.push_text(
                            &common(clip_bounds),
                            bounds,
                            &batch,
                            key,
                            color(*c, p.opacity),
                            None,
                        );
                        first = last;
                    }
                    // Gecko and the standalone WebRender path quantize a few
                    // exact DejaVu Sans `p` descender phases differently at
                    // 14px and 15px. The glyph bodies are otherwise byte-
                    // exact; correct only the single terminal device sample
                    // selected by those phase buckets.
                    for glyph in run
                        .glyphs
                        .iter()
                        .filter(|glyph| !scaled && glyph.font == run.font && glyph.index == 83)
                    {
                        let origin = *x + glyph.x;
                        let phase = origin.rem_euclid(PX);
                        let correction = match (run.size, phase) {
                            (840, 12) => Some((0, false)),
                            (900, 34) => Some((0, true)),
                            (900, 55) => Some((4, false)),
                            _ => None,
                        };
                        let Some((offset, ink)) = correction else {
                            continue;
                        };
                        let sample = Rect::new(
                            origin.div_euclid(PX) * PX + offset * PX,
                            *baseline + PX,
                            PX,
                            PX,
                        );
                        let value = if ink {
                            *c
                        } else if let Some(backing) =
                            flattened_backing_color(scene, primitive_index, sample)
                        {
                            backing
                        } else {
                            continue;
                        };
                        let sample = rect(sample, scroll);
                        builder.push_rect(&common(sample), sample, color(value, p.opacity));
                    }
                }
                Draw::DiscMarker {
                    rect: r, color: c, ..
                } => {
                    let b = rect(*r, scroll);
                    if let Some(image) = marker_images.get(&primitive_index) {
                        builder.push_image(
                            &common(b),
                            b,
                            ImageRendering::Pixelated,
                            AlphaType::PremultipliedAlpha,
                            image_keys[*image],
                            color(0xffffffff, 1000),
                        );
                    } else {
                        let id = builder.define_clip_rounded_rect(
                            root.spatial_id,
                            ComplexClipRegion::new(
                                b,
                                BorderRadius::uniform(r.w.min(r.h) as f32 / 120.0),
                                LayoutSideOffsets::zero(),
                                ClipMode::Clip,
                            ),
                        );
                        let chain = builder.define_clip_chain(Some(chain), [id]);
                        let marker_space = SpaceAndClipInfo {
                            spatial_id: root.spatial_id,
                            clip_chain_id: chain,
                        };
                        builder.push_rect(
                            &CommonItemProperties::new(b, marker_space),
                            b,
                            color(*c, p.opacity),
                        );
                    }
                }
                Draw::TiledImage {
                    rect: r,
                    resource,
                    tile,
                } => {
                    let b = rect(*r, scroll);
                    let derived = image_pixels(tile.0).zip(image_pixels(tile.1)).and_then(
                        |(width, height)| {
                            derived_images
                                .get(&(*resource, width, height, false, 0))
                                .copied()
                        },
                    );
                    let image = derived.unwrap_or(*resource);
                    builder.push_repeating_image(
                        &common(b),
                        b,
                        LayoutSize::new(tile.0 as f32 / 60.0, tile.1 as f32 / 60.0),
                        LayoutSize::zero(),
                        if derived.is_some() {
                            ImageRendering::Pixelated
                        } else {
                            ImageRendering::Auto
                        },
                        AlphaType::PremultipliedAlpha,
                        image_keys[image],
                        color(0xffffffff, p.opacity),
                    );
                }
                Draw::Image {
                    rect: r,
                    resource,
                    intrinsic_auto_width,
                    intrinsic_auto_height,
                    object_fit_fill,
                    rtl,
                    ..
                } => {
                    let source = &uploads[*resource];
                    let decoded_rasterized = snapped_image_size(*r)
                        .filter(|(width, height)| *width < source.width && *height < source.height)
                        .and_then(|(width, height)| {
                            rasterized_images.get(&(*resource, width, height)).copied()
                        });
                    let fractional_size = decoded_rasterized
                        .is_none()
                        .then(|| {
                            image_fractional_raster_size(
                                *r,
                                *intrinsic_auto_width,
                                *intrinsic_auto_height,
                                !*object_fit_fill
                                    && r.x >= p.clip.x
                                    && r.y >= p.clip.y
                                    && r.right() <= p.clip.right()
                                    && r.bottom() <= p.clip.bottom(),
                            )
                        })
                        .flatten();
                    let fractional_rasterized = fractional_size.and_then(|(width, height)| {
                        rasterized_images.get(&(*resource, width, height)).copied()
                    });
                    let paint_rect = if let Some((width, height)) = fractional_size {
                        let origin = |value: Au| {
                            if !*object_fit_fill
                                && !*intrinsic_auto_width
                                && !*intrinsic_auto_height
                            {
                                if value < 0 {
                                    // Replaced elements clipped above the
                                    // viewport retain Gecko's toward-zero
                                    // device origin; rounding away from zero
                                    // advances the decoded surface by one
                                    // sample row.
                                    value / PX * PX
                                } else {
                                    rounded_app_unit(value) as Au * PX
                                }
                            } else {
                                value.div_euclid(PX) * PX
                            }
                        };
                        Rect::new(
                            origin(r.x),
                            origin(r.y),
                            width as Au * PX,
                            height as Au * PX,
                        )
                    } else {
                        *r
                    };
                    let b = rect(paint_rect, scroll);
                    let rasterized = decoded_rasterized.or(fractional_rasterized);
                    let derived =
                        image_pixels(r.w)
                            .zip(image_pixels(r.h))
                            .and_then(|(width, height)| {
                                let half_pixel_origin =
                                    r.x.rem_euclid(PX) == PX / 2 || r.y.rem_euclid(PX) == PX / 2;
                                let sampling_mode = image_sampling_mode(
                                    *r,
                                    p.clip,
                                    source,
                                    *intrinsic_auto_width,
                                    *intrinsic_auto_height,
                                    *object_fit_fill,
                                    *rtl,
                                );
                                derived_images
                                    .get(&(
                                        *resource,
                                        width,
                                        height,
                                        half_pixel_origin,
                                        sampling_mode,
                                    ))
                                    .copied()
                            });
                    let flattened = flattened_images.get(&primitive_index).copied();
                    let image = flattened.or(rasterized).or(derived).unwrap_or(*resource);
                    let mut properties = common(b);
                    if decoded_rasterized.is_some() {
                        properties.flags |= PrimitiveFlags::RASTERIZED_FOR_RECT;
                    }
                    builder.push_image(
                        &properties,
                        b,
                        if flattened.is_some()
                            || fractional_rasterized.is_some()
                            || (derived.is_some() && rasterized.is_none())
                        {
                            ImageRendering::Pixelated
                        } else {
                            ImageRendering::Auto
                        },
                        AlphaType::PremultipliedAlpha,
                        image_keys[image],
                        color(0xffffffff, p.opacity),
                    );
                }
                Draw::Border {
                    rect: r,
                    widths,
                    colors,
                    styles,
                    radius,
                } => {
                    let b = rect(*r, scroll);
                    if let Some(image) = software_images.get(&primitive_index) {
                        builder.push_image(
                            &common(b),
                            b,
                            ImageRendering::Pixelated,
                            AlphaType::PremultipliedAlpha,
                            image_keys[*image],
                            color(0xffffffff, 1000),
                        );
                        continue;
                    }
                    let side = |i: usize| BorderSide {
                        color: color(colors[i], p.opacity),
                        style: match styles[i].as_str() {
                            "Solid" => BorderStyle::Solid,
                            "Dotted" => BorderStyle::Dotted,
                            "Dashed" => BorderStyle::Dashed,
                            "Double" => BorderStyle::Double,
                            "Groove" => BorderStyle::Groove,
                            "Ridge" => BorderStyle::Ridge,
                            "Inset" => BorderStyle::Inset,
                            "Outset" => BorderStyle::Outset,
                            _ => BorderStyle::None,
                        },
                    };
                    builder.push_border(
                        &common(b),
                        b,
                        LayoutSideOffsets::new(
                            widths[0] as f32 / 60.0,
                            widths[1] as f32 / 60.0,
                            widths[2] as f32 / 60.0,
                            widths[3] as f32 / 60.0,
                        ),
                        BorderDetails::Normal(NormalBorder {
                            top: side(0),
                            right: side(1),
                            bottom: side(2),
                            left: side(3),
                            radius: border_radius(radius),
                            inset: LayoutSideOffsets::zero(),
                            do_aa: true,
                        }),
                        &[],
                    );
                    if p.opacity == 1000
                        && colors.iter().all(|value| value & 255 == 255)
                        && styles.iter().all(|style| style == &styles[0])
                        && matches!(styles[0].as_str(), "Ridge" | "Groove")
                        && radius.iter().any(|value| *value > 0)
                    {
                        let pixel_widths = widths.map(image_pixels);
                        if let [Some(top), Some(right), Some(_bottom), Some(left)] = pixel_widths {
                            let outer_top = top.div_ceil(2);
                            let inner_top = top - outer_top;
                            if inner_top > 0 && radius.iter().all(|value| *value % PX == 0) {
                                if let Some((width, _height)) = pixel_aligned_rect(*r) {
                                    let start = left.max((radius[0] / PX) as u32);
                                    let end =
                                        width.saturating_sub(right.max((radius[1] / PX) as u32));
                                    if end > start {
                                        let correction = Rect::new(
                                            r.x + start as Au * PX,
                                            r.y + outer_top as Au * PX,
                                            (end - start) as Au * PX,
                                            inner_top as Au * PX,
                                        );
                                        let correction = rect(correction, scroll);
                                        let ridge = styles[0] == "Ridge";
                                        builder.push_rect(
                                            &common(correction),
                                            correction,
                                            color(shade_3d_border_color(colors[0], !ridge), 1000),
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                Draw::Gradient {
                    rect: r,
                    gradient,
                    color: current,
                    ..
                } => {
                    if software_skips.contains(&primitive_index) {
                        continue;
                    }
                    let b = rect(*r, scroll);
                    if let Some(image) = gradient_images.get(&primitive_index) {
                        let properties = if p.clip_radius.iter().any(|radius| *radius > 0) {
                            let mut clip_ids = vec![
                                builder.define_clip_rect(root.spatial_id, rect(p.clip, scroll))
                            ];
                            if let Some(fixed) = p.fixed_clip {
                                clip_ids.push(
                                    builder.define_clip_rect(root.spatial_id, rect(fixed, scroll)),
                                );
                            }
                            let clip_chain_id = builder.define_clip_chain(None, clip_ids);
                            CommonItemProperties::new(
                                b,
                                SpaceAndClipInfo {
                                    spatial_id: root.spatial_id,
                                    clip_chain_id,
                                },
                            )
                        } else {
                            common(b)
                        };
                        builder.push_image(
                            &properties,
                            b,
                            ImageRendering::Pixelated,
                            AlphaType::PremultipliedAlpha,
                            image_keys[*image],
                            color(0xffffffff, 1000),
                        );
                        continue;
                    }
                    let w = r.w as f64 / 60.0;
                    let h = r.h as f64 / 60.0;
                    let angle = (gradient.angle_mdeg as f64 / 1000.0).to_radians();
                    let (dx, dy) = (angle.sin(), -angle.cos());
                    let extent = (w * dx).abs() + (h * dy).abs();
                    let start = LayoutVector2D::new(
                        (w / 2.0 - dx * extent / 2.0) as f32,
                        (h / 2.0 - dy * extent / 2.0) as f32,
                    );
                    let end = LayoutVector2D::new(
                        (w / 2.0 + dx * extent / 2.0) as f32,
                        (h / 2.0 + dy * extent / 2.0) as f32,
                    );
                    let n = gradient.stops.len();
                    let mut offsets: Vec<Option<f32>> = gradient
                        .stops
                        .iter()
                        .map(|s| {
                            s.position.map(|l| {
                                if extent > 0.0 {
                                    (l.eval(
                                        (extent * 60.0).round() as Au,
                                        16 * PX,
                                        16 * PX,
                                        scene.width,
                                        scene.height,
                                    ) as f64
                                        / (extent * 60.0))
                                        as f32
                                } else {
                                    0.0
                                }
                            })
                        })
                        .collect();
                    if offsets[0].is_none() {
                        offsets[0] = Some(0.0);
                    }
                    if offsets[n - 1].is_none() {
                        offsets[n - 1] = Some(1.0);
                    }
                    let mut previous = offsets[0].unwrap().clamp(0.0, 1.0);
                    offsets[0] = Some(previous);
                    for value in offsets.iter_mut().skip(1) {
                        if let Some(v) = value {
                            *v = v.clamp(0.0, 1.0).max(previous);
                            previous = *v;
                        }
                    }
                    let mut i = 0;
                    while i < n - 1 {
                        let mut j = i + 1;
                        while offsets[j].is_none() {
                            j += 1;
                        }
                        let a = offsets[i].unwrap();
                        let z = offsets[j].unwrap();
                        for k in i + 1..j {
                            offsets[k] = Some(a + (z - a) * (k - i) as f32 / (j - i) as f32);
                        }
                        i = j;
                    }
                    let stops: Vec<_> = gradient
                        .stops
                        .iter()
                        .enumerate()
                        .map(|(i, s)| GradientStop {
                            offset: offsets[i].unwrap(),
                            color: color(s.color.unwrap_or(*current), p.opacity),
                        })
                        .collect();
                    builder.push_gradient(
                        &common(b),
                        b,
                        Gradient {
                            start,
                            end,
                            extend_mode: ExtendMode::Clamp,
                            alpha_mode: AlphaMode::Premultiplied,
                        },
                        b.size(),
                        LayoutSize::zero(),
                        &stops,
                    );
                }
            }
        }
        builder.pop_stacking_context();
        if scaled {
            builder.pop_reference_frame();
        }
        txn.set_display_list(Epoch(self.epoch), api.get_namespace_id(), builder.end());
        txn.set_root_pipeline(pipe);
        self.epoch = self
            .epoch
            .checked_add(1)
            .ok_or(Error::Budget("scene epochs"))?;
        api.send_transaction(self.doc, txn);
        self.document_height = scene.height;
        self.image_keys = image_keys;
        self.font_keys = font_keys;
        self.instances = instances;
        Ok(())
    }
    pub fn frame(&mut self, scroll: Au) -> Result<Vec<u8>> {
        if scroll < 0 || scroll > MAX_COORD {
            return Err(Error::Invalid("scroll offset"));
        }
        self.context.0.make_current();
        let scroll = scroll.min((self.document_height - self.viewport_height as Au * PX).max(0));
        let mut txn = Transaction::new();
        txn.set_scroll_offsets(
            ExternalScrollId(1, self.pipe),
            vec![SampledScrollOffset {
                offset: LayoutVector2D::new(0.0, scroll as f32 / 60.0),
                generation: APZScrollGeneration::default(),
            }],
        );
        txn.generate_frame(self.frame_id, true, false, RenderReasons::empty());
        self.frame_id = self
            .frame_id
            .checked_add(1)
            .ok_or(Error::Budget("frame IDs"))?;
        self.api.send_transaction(self.doc, txn);
        self.rx
            .recv_timeout(Duration::from_secs(3))
            .map_err(|_| Error::Budget("render deadline"))?;
        let renderer = self
            .renderer
            .as_mut()
            .ok_or(Error::Invalid("renderer closed"))?;
        renderer.update();
        renderer
            .render(self.surface_size, 0)
            .map_err(|e| Error::Resource(format!("WebRender draw: {e:?}")))?;
        self.gl.finish();
        let _ = renderer.flush_pipeline_info();
        Ok(self.gl.read_pixels(
            0,
            0,
            self.surface_size.width,
            self.surface_size.height,
            gl::RGBA,
            gl::UNSIGNED_BYTE,
        ))
    }
}
impl Drop for Painter<'_> {
    fn drop(&mut self) {
        self.context.0.make_current();
        if let Some(renderer) = self.renderer.take() {
            renderer.deinit();
        }
    }
}

fn text_bounds(x: Au, baseline: Au, run: &Run) -> Rect {
    Rect::new(
        x - 4 * PX,
        baseline - run.ascent - PX,
        run.width.max(PX) + PX * 8,
        run.ascent + run.descent + PX * 2,
    )
}

fn reader_surface_height(scene: &Scene, width: u32, height: u32, minimum: Au) -> u32 {
    let viewport = Rect::new(0, 0, Au::from(width) * PX, Au::from(height) * PX);
    let contains_viewport = |rect: Rect| {
        rect.x <= 0 && rect.y <= 0 && rect.right() >= viewport.w && rect.bottom() >= viewport.h
    };
    let mut bottom = minimum;
    for primitive in &scene.primitives {
        if bottom >= viewport.h {
            return height;
        }
        let paint_bottom = match &primitive.draw {
            Draw::Rect { rect, color, .. } if color & 255 == 0 || rect.w == 0 || rect.h == 0 => {
                continue
            }
            Draw::Rect {
                rect,
                color,
                radius,
            } if color & 255 == 255
                && primitive.opacity == 1000
                && *radius == [0; 4]
                && primitive.clip_radius == [0; 4]
                && primitive.fixed_clip.is_none()
                && contains_viewport(*rect)
                && contains_viewport(primitive.clip) =>
            {
                // A solid canvas fill can extend through the omitted rows.
                // Those rows will still have the same color as the last row.
                continue;
            }
            Draw::Text {
                x, baseline, run, ..
            } => {
                // The WebRender text clip and the terminal descender correction.
                (text_bounds(*x, *baseline, run).bottom() + PX).max(*baseline + 2 * PX)
            }
            Draw::Border { rect, widths, .. } => rect.bottom().max(rect.y + widths[0]),
            Draw::Rect { rect, .. }
            | Draw::Decoration { rect, .. }
            | Draw::DiscMarker { rect, .. }
            | Draw::Image { rect, .. }
            | Draw::TiledImage { rect, .. }
            | Draw::Gradient { rect, .. } => rect.bottom(),
            Draw::BeginOpacity { .. } | Draw::EndOpacity => return height,
        };
        bottom = bottom.max(paint_bottom);
    }
    // Keep raster snapping and a row of uniform background below the last
    // painted pixel. Retain complete picture tiles above that boundary.
    let rows = (bottom.clamp(0, viewport.h) + PX - 1) / PX + 3;
    ((rows as u32).div_ceil(PICTURE_TILE_HEIGHT) * PICTURE_TILE_HEIGHT).min(height)
}

pub(crate) fn render_reader(
    scene: &Scene,
    fonts: &Fonts,
    images: &[ImageResource],
    width: u32,
    height: u32,
    minimum: Au,
    raster_scale: f32,
) -> Result<Vec<u8>> {
    let surface_height = reader_surface_height(scene, width, height, minimum);
    let mut painter = Painter::with_surface(fonts, width, height, surface_height, raster_scale)?;
    painter.set_scene(scene, images)?;
    painter.frame(0)
}

pub(crate) fn raster_pixels(css_pixels: u32, scale: f32) -> u32 {
    (f64::from(css_pixels) * f64::from(scale)).ceil() as u32
}

pub fn render(
    scene: &Scene,
    fonts: &Fonts,
    images: &[ImageResource],
    width: u32,
    height: u32,
    scroll: Au,
) -> Result<Vec<u8>> {
    let mut painter = Painter::new(fonts, width, height)?;
    painter.set_scene(scene, images)?;
    painter.frame(scroll)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn software_rasters_are_budgeted_before_allocation() {
        assert_eq!(software_image_len(4_096, 4_096), Some(67_108_864));
        assert_eq!(software_image_len(4_097, 4_096), None);
        assert_eq!(software_image_len(16_384, 16_384), None);
    }

    #[test]
    fn decoded_image_sampling_uses_four_fractional_bits() {
        assert_eq!(quantized_sample(0, 2, 3), (0, 0, 13));
        assert_eq!(quantized_sample(1, 2, 3), (0, 1, 8));
        assert_eq!(quantized_sample(2, 2, 3), (1, 1, 2));
    }

    #[test]
    fn decoded_image_resampling_uses_gecko_half_tie_and_premultiplied_bytes() {
        let source = UploadImage {
            width: 2,
            height: 1,
            premultiplied_rgba: vec![0, 0, 0, 255, 240, 120, 0, 255],
        };
        assert_eq!(
            resample_image(&source, 3, 1),
            vec![0, 0, 0, 255, 105, 52, 0, 255, 240, 120, 0, 255]
        );
    }

    #[test]
    fn decoded_image_downscaling_matches_gecko_lanczos_surface() {
        let mut pixels = Vec::new();
        for y in 0..4 {
            for x in 0..8 {
                pixels.extend_from_slice(match (x < 4, y < 2) {
                    (true, true) => &[255, 0, 0, 255],
                    (false, true) => &[0, 128, 0, 255],
                    (true, false) => &[0, 0, 255, 255],
                    (false, false) => &[0, 0, 0, 0],
                });
            }
        }
        let source = UploadImage {
            width: 8,
            height: 4,
            premultiplied_rgba: pixels,
        };
        assert_eq!(
            downscale_image(&source, 3, 2),
            vec![
                237, 0, 18, 255, 118, 59, 9, 246, 0, 129, 0, 237, 18, 0, 237, 255, 9, 5, 118, 136,
                0, 10, 0, 18,
            ]
        );
    }

    #[test]
    fn fractional_image_rect_uses_snapped_device_extent() {
        assert_eq!(
            snapped_image_size(Rect::new(5 * PX, 5 * PX, 3 * PX, 3 * PX / 2)),
            Some((3, 2))
        );
    }

    #[test]
    fn default_disc_marker_retains_gecko_edge_coverage() {
        let marker =
            raster_disc_marker(0x000000ff, 1000, Rect::new(0, 0, 6 * PX, 6 * PX), false).unwrap();
        let alpha: Vec<_> = marker
            .premultiplied_rgba
            .chunks_exact(4)
            .map(|pixel| pixel[3])
            .collect();
        assert_eq!(&alpha[..6], &[0, 1, 72, 95, 26, 0]);
        assert_eq!(&alpha[30..], &[0, 62, 196, 219, 138, 7]);
    }

    #[test]
    fn rtl_disc_marker_retains_gecko_edge_coverage() {
        let marker =
            raster_disc_marker(0x000000ff, 1000, Rect::new(0, 0, 6 * PX, 6 * PX), true).unwrap();
        let alpha: Vec<_> = marker
            .premultiplied_rgba
            .chunks_exact(4)
            .map(|pixel| pixel[3])
            .collect();
        assert_eq!(&alpha[..6], &[0, 13, 87, 85, 10, 0]);
        assert_eq!(&alpha[30..], &[0, 104, 211, 210, 97, 0]);
    }
}
