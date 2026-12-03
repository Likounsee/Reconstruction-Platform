//! Bounded decoding of common Unity Texture2D stream formats into RGBA8 pixels.
//!
//! Supported Unity TextureFormat values: RGB24 (3), RGBA32 (4), DXT1 (10),
//! DXT3 (11), DXT5 (12), BC4 (26), BC5 (27), and BGRA32 (14).
//! Other formats are rejected explicitly.
use thiserror::Error;

const MAX_DIMENSION: u32 = 16_384;
const MAX_PIXELS: u64 = 64 * 1024 * 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum UnityTextureError {
    #[error("texture dimensions {width}x{height} are outside the supported safety limits")]
    InvalidDimensions { width: u32, height: u32 },
    #[error("Unity TextureFormat {0} is not supported by this decoder")]
    UnsupportedFormat(i64),
    #[error("texture stream is truncated: need at least {required} bytes, got {actual}")]
    Truncated { required: usize, actual: usize },
    #[error("texture buffer size overflow")]
    SizeOverflow,
}

fn rgb565(value: u16) -> [u8; 3] {
    let r = ((value >> 11) & 0x1f) as u8;
    let g = ((value >> 5) & 0x3f) as u8;
    let b = (value & 0x1f) as u8;
    [(r << 3) | (r >> 2), (g << 2) | (g >> 4), (b << 3) | (b >> 2)]
}

fn color_palette(block: &[u8], force_four: bool) -> [[u8; 4]; 4] {
    let c0 = u16::from_le_bytes([block[0], block[1]]);
    let c1 = u16::from_le_bytes([block[2], block[3]]);
    let a = rgb565(c0);
    let b = rgb565(c1);
    let mut colors = [[0_u8; 4]; 4];
    colors[0] = [a[0], a[1], a[2], 255];
    colors[1] = [b[0], b[1], b[2], 255];
    if c0 > c1 || force_four {
        for channel in 0..3 {
            colors[2][channel] = ((2 * u16::from(a[channel]) + u16::from(b[channel])) / 3) as u8;
            colors[3][channel] = ((u16::from(a[channel]) + 2 * u16::from(b[channel])) / 3) as u8;
        }
        colors[2][3] = 255;
        colors[3][3] = 255;
    } else {
        for channel in 0..3 {
            colors[2][channel] = ((u16::from(a[channel]) + u16::from(b[channel])) / 2) as u8;
        }
        colors[2][3] = 255;
        colors[3] = [0, 0, 0, 0];
    }
    colors
}

fn write_block_pixel(
    output: &mut [u8], width: usize, height: usize,
    block_x: usize, block_y: usize, local_x: usize, local_y: usize, rgba: [u8; 4],
) {
    let x = block_x * 4 + local_x;
    let y = block_y * 4 + local_y;
    if x >= width || y >= height { return; }
    let offset = (y * width + x) * 4;
    output[offset..offset + 4].copy_from_slice(&rgba);
}

fn decode_bc1_block(block: &[u8], output: &mut [u8], width: usize, height: usize, bx: usize, by: usize) {
    let palette = color_palette(block, false);
    let indices = u32::from_le_bytes(block[4..8].try_into().expect("fixed BC1 block"));
    for pixel in 0..16 {
        let index = ((indices >> (pixel * 2)) & 3) as usize;
        write_block_pixel(output, width, height, bx, by, pixel % 4, pixel / 4, palette[index]);
    }
}

fn decode_bc2_block(block: &[u8], output: &mut [u8], width: usize, height: usize, bx: usize, by: usize) {
    let alpha_bits = u64::from_le_bytes(block[0..8].try_into().expect("fixed BC2 alpha block"));
    let palette = color_palette(&block[8..16], true);
    let color_indices = u32::from_le_bytes(block[12..16].try_into().expect("fixed BC2 color block"));
    for pixel in 0..16 {
        let color_index = ((color_indices >> (pixel * 2)) & 3) as usize;
        let alpha = ((alpha_bits >> (pixel * 4)) & 0x0f) as u8 * 17;
        let mut color = palette[color_index];
        color[3] = alpha;
        write_block_pixel(output, width, height, bx, by, pixel % 4, pixel / 4, color);
    }
}

fn decode_bc3_block(block: &[u8], output: &mut [u8], width: usize, height: usize, bx: usize, by: usize) {
    let alpha0 = block[0];
    let alpha1 = block[1];
    let mut alpha_table = [0_u8; 8];
    alpha_table[0] = alpha0;
    alpha_table[1] = alpha1;
    if alpha0 > alpha1 {
        for index in 1..7 {
            alpha_table[index + 1] = (((7 - index) as u16 * u16::from(alpha0)
                + index as u16 * u16::from(alpha1)) / 7) as u8;
        }
    } else {
        for index in 1..5 {
            alpha_table[index + 1] = (((5 - index) as u16 * u16::from(alpha0)
                + index as u16 * u16::from(alpha1)) / 5) as u8;
        }
        alpha_table[6] = 0;
        alpha_table[7] = 255;
    }
    let mut alpha_bits = 0_u64;
    for (index, byte) in block[2..8].iter().enumerate() {
        alpha_bits |= u64::from(*byte) << (index * 8);
    }
    let palette = color_palette(&block[8..16], true);
    let color_indices = u32::from_le_bytes(block[12..16].try_into().expect("fixed BC3 block"));
    for pixel in 0..16 {
        let color_index = ((color_indices >> (pixel * 2)) & 3) as usize;
        let alpha_index = ((alpha_bits >> (pixel * 3)) & 7) as usize;
        let mut color = palette[color_index];
        color[3] = alpha_table[alpha_index];
        write_block_pixel(output, width, height, bx, by, pixel % 4, pixel / 4, color);
    }
}


fn decode_bc4_channel(block: &[u8], pixels: &mut [u8; 16]) {
    let endpoint0 = block[0];
    let endpoint1 = block[1];
    let mut palette = [0_u8; 8];
    palette[0] = endpoint0;
    palette[1] = endpoint1;
    if endpoint0 > endpoint1 {
        for index in 1..7 {
            palette[index + 1] = (((7 - index) as u16 * u16::from(endpoint0)
                + index as u16 * u16::from(endpoint1)) / 7) as u8;
        }
    } else {
        for index in 1..5 {
            palette[index + 1] = (((5 - index) as u16 * u16::from(endpoint0)
                + index as u16 * u16::from(endpoint1)) / 5) as u8;
        }
        palette[6] = 0;
        palette[7] = 255;
    }
    let mut indices = 0_u64;
    for (index, byte) in block[2..8].iter().enumerate() {
        indices |= u64::from(*byte) << (index * 8);
    }
    for (pixel, output) in pixels.iter_mut().enumerate() {
        *output = palette[((indices >> (pixel * 3)) & 7) as usize];
    }
}

fn decode_bc4_block(block: &[u8], output: &mut [u8], width: usize, height: usize, bx: usize, by: usize) {
    let mut channel = [0_u8; 16];
    decode_bc4_channel(block, &mut channel);
    for (pixel, value) in channel.into_iter().enumerate() {
        write_block_pixel(output, width, height, bx, by, pixel % 4, pixel / 4, [value, 0, 0, 255]);
    }
}

fn decode_bc5_block(block: &[u8], output: &mut [u8], width: usize, height: usize, bx: usize, by: usize) {
    let mut red = [0_u8; 16];
    let mut green = [0_u8; 16];
    decode_bc4_channel(&block[..8], &mut red);
    decode_bc4_channel(&block[8..16], &mut green);
    for pixel in 0..16 {
        write_block_pixel(output, width, height, bx, by, pixel % 4, pixel / 4, [red[pixel], green[pixel], 0, 255]);
    }
}

/// Decode a Unity Texture2D stream to tightly packed row-major RGBA8 pixels.
/// texture_format is the numeric Unity TextureFormat enum value.
pub fn decode_unity_texture_rgba8(
    bytes: &[u8], width: u32, height: u32, texture_format: i64,
) -> Result<Vec<u8>, UnityTextureError> {
    let pixels = u64::from(width).checked_mul(u64::from(height)).ok_or(UnityTextureError::SizeOverflow)?;
    if width == 0 || height == 0 || width > MAX_DIMENSION || height > MAX_DIMENSION || pixels > MAX_PIXELS {
        return Err(UnityTextureError::InvalidDimensions { width, height });
    }
    let pixel_bytes = usize::try_from(pixels.checked_mul(4).ok_or(UnityTextureError::SizeOverflow)?)
        .map_err(|_| UnityTextureError::SizeOverflow)?;
    let required = match texture_format {
        3 => usize::try_from(pixels.checked_mul(3).ok_or(UnityTextureError::SizeOverflow)?)
            .map_err(|_| UnityTextureError::SizeOverflow)?,
        4 | 14 => pixel_bytes,
        10 | 11 | 12 | 26 | 27 => {
            let blocks_x = u64::from(width.div_ceil(4));
            let blocks_y = u64::from(height.div_ceil(4));
            let block_bytes = if matches!(texture_format, 10 | 26) { 8 } else { 16 };
            usize::try_from(blocks_x.checked_mul(blocks_y).and_then(|v| v.checked_mul(block_bytes))
                .ok_or(UnityTextureError::SizeOverflow)?).map_err(|_| UnityTextureError::SizeOverflow)?
        }
        other => return Err(UnityTextureError::UnsupportedFormat(other)),
    };
    if bytes.len() < required {
        return Err(UnityTextureError::Truncated { required, actual: bytes.len() });
    }

    let mut output = vec![0_u8; pixel_bytes];
    match texture_format {
        3 => {
            for (source, target) in bytes[..required].chunks_exact(3).zip(output.chunks_exact_mut(4)) {
                target.copy_from_slice(&[source[0], source[1], source[2], 255]);
            }
        }
        4 => output.copy_from_slice(&bytes[..required]),
        14 => {
            for (source, target) in bytes[..required].chunks_exact(4).zip(output.chunks_exact_mut(4)) {
                target.copy_from_slice(&[source[2], source[1], source[0], source[3]]);
            }
        }
        10 | 11 | 12 | 26 | 27 => {
            let blocks_x = width.div_ceil(4) as usize;
            let blocks_y = height.div_ceil(4) as usize;
            let block_size = if matches!(texture_format, 10 | 26) { 8 } else { 16 };
            for by in 0..blocks_y {
                for bx in 0..blocks_x {
                    let offset = (by * blocks_x + bx) * block_size;
                    let block = &bytes[offset..offset + block_size];
                    if texture_format == 26 {
                        decode_bc4_block(block, &mut output, width as usize, height as usize, bx, by);
                    } else if texture_format == 27 {
                        decode_bc5_block(block, &mut output, width as usize, height as usize, bx, by);
                    } else if texture_format == 10 {
                        decode_bc1_block(block, &mut output, width as usize, height as usize, bx, by);
                    } else if texture_format == 11 {
                        decode_bc2_block(block, &mut output, width as usize, height as usize, bx, by);
                    } else {
                        decode_bc3_block(block, &mut output, width as usize, height as usize, bx, by);
                    }
                }
            }
        }
        _ => unreachable!("format validated above"),
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_rgb24_rgba32_and_bgra32() {
        assert_eq!(decode_unity_texture_rgba8(&[1, 2, 3], 1, 1, 3).unwrap(), [1, 2, 3, 255]);
        assert_eq!(decode_unity_texture_rgba8(&[1, 2, 3, 4], 1, 1, 4).unwrap(), [1, 2, 3, 4]);
        assert_eq!(decode_unity_texture_rgba8(&[3, 2, 1, 4], 1, 1, 14).unwrap(), [1, 2, 3, 4]);
    }

    #[test]
    fn decodes_dxt1_solid_red_block() {
        let mut block = Vec::from(0xf800_u16.to_le_bytes());
        block.extend_from_slice(&0x0000_u16.to_le_bytes());
        block.extend_from_slice(&[0; 4]);
        let rgba = decode_unity_texture_rgba8(&block, 4, 4, 10).unwrap();
        assert_eq!(&rgba[..4], &[255, 0, 0, 255]);
        assert_eq!(rgba.len(), 4 * 4 * 4);
    }

    #[test]
    fn decodes_dxt3_explicit_alpha() {
        let mut block = vec![0xff; 8];
        block.extend_from_slice(&0x07e0_u16.to_le_bytes());
        block.extend_from_slice(&0x0000_u16.to_le_bytes());
        block.extend_from_slice(&[0; 4]);
        let rgba = decode_unity_texture_rgba8(&block, 4, 4, 11).unwrap();
        assert_eq!(&rgba[..4], &[0, 255, 0, 255]);
    }

    #[test]
    fn decodes_dxt5_alpha_and_color() {
        let mut block = vec![255, 0, 0, 0, 0, 0, 0, 0];
        block.extend_from_slice(&0x07e0_u16.to_le_bytes());
        block.extend_from_slice(&0x0000_u16.to_le_bytes());
        block.extend_from_slice(&[0; 4]);
        let rgba = decode_unity_texture_rgba8(&block, 4, 4, 12).unwrap();
        assert_eq!(&rgba[..4], &[0, 255, 0, 255]);
    }

    #[test]
    fn decodes_bc4_and_bc5_single_and_dual_channels() {
        let mut bc4 = vec![200, 100, 0, 0, 0, 0, 0, 0];
        let red = decode_unity_texture_rgba8(&bc4, 4, 4, 26).unwrap();
        assert_eq!(&red[..4], &[200, 0, 0, 255]);
        bc4.extend_from_slice(&[80, 40, 0, 0, 0, 0, 0, 0]);
        let rg = decode_unity_texture_rgba8(&bc4, 4, 4, 27).unwrap();
        assert_eq!(&rg[..4], &[200, 80, 0, 255]);
    }

    #[test]
    fn clips_partial_compressed_blocks_and_rejects_bad_inputs() {
        let block = [0_u8; 8];
        assert_eq!(decode_unity_texture_rgba8(&block, 1, 1, 10).unwrap().len(), 4);
        assert!(matches!(decode_unity_texture_rgba8(&[], 4, 4, 10), Err(UnityTextureError::Truncated { .. })));
        assert!(matches!(decode_unity_texture_rgba8(&[], 1, 1, 999), Err(UnityTextureError::UnsupportedFormat(999))));
        assert!(matches!(decode_unity_texture_rgba8(&[], 0, 1, 4), Err(UnityTextureError::InvalidDimensions { .. })));
    }
}
