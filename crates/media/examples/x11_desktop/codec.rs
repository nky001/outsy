//! Changed rectangles with run-length coded pixels: lossless, and small for
//! the flat areas a desktop is made of. A stand-in for a video codec.

use outsy_media::Rect;

/// A picture as `0x00RRGGBB` pixels.
pub struct Picture {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u32>,
}

impl Picture {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            pixels: vec![0; (width * height) as usize],
        }
    }
}

/// Append one rectangle: its place, then runs of (length, colour).
/// `bgrx` holds its pixels, four bytes each, row by row.
pub fn encode(out: &mut Vec<u8>, r: Rect, bgrx: &[u8]) {
    for v in [r.x as u32, r.y as u32, r.w, r.h] {
        out.extend_from_slice(&(v as u16).to_be_bytes());
    }
    let mut pixels = bgrx
        .as_chunks::<4>()
        .0
        .iter()
        .map(|p| [p[2], p[1], p[0]])
        .peekable();
    while let Some(colour) = pixels.next() {
        let mut run = 1u16;
        while run < u16::MAX && pixels.next_if_eq(&colour).is_some() {
            run += 1;
        }
        out.extend_from_slice(&run.to_be_bytes());
        out.extend_from_slice(&colour);
    }
}

/// Draw every rectangle of a frame. `None` if the data is not well formed.
pub fn apply(picture: &mut Picture, mut data: &[u8]) -> Option<()> {
    fn take<'a>(data: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        let (head, rest) = data.split_at_checked(n)?;
        *data = rest;
        Some(head)
    }
    fn number(data: &mut &[u8]) -> Option<u32> {
        let b = take(data, 2)?;
        Some(u32::from(u16::from_be_bytes([b[0], b[1]])))
    }
    while !data.is_empty() {
        let (x, y) = (number(&mut data)?, number(&mut data)?);
        let (w, h) = (number(&mut data)?, number(&mut data)?);
        if x + w > picture.width || y + h > picture.height {
            return None;
        }
        let mut at = 0;
        while at < w * h {
            let run = number(&mut data)?;
            let c = take(&mut data, 3)?;
            let colour = u32::from_be_bytes([0, c[0], c[1], c[2]]);
            if run == 0 || at + run > w * h {
                return None;
            }
            for i in at..at + run {
                picture.pixels[((y + i / w) * picture.width + x + i % w) as usize] = colour;
            }
            at += run;
        }
    }
    Some(())
}
