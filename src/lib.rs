use anyhow::{anyhow, Context, Result};
use tokio::net::TcpStream;
use tokio::io::AsyncReadExt;

// Upper bound for handshake packet payload (excluding length varint). Vanilla is tiny (<300 bytes),
// but modded (Forge/Fabric with extra data) can be larger. 32 KiB should be ample while protecting memory.
pub const MAX_HANDSHAKE_PACKET: usize = 32 * 1024;

pub async fn read_framed_packet(stream: &mut TcpStream) -> Result<Vec<u8>> {
    // Read length VarInt (max 5 bytes) first.
    let mut len_bytes = Vec::with_capacity(5);
    loop {
        let mut b = [0u8;1];
        let n = stream.read(&mut b).await?;
        if n == 0 { return Err(anyhow!("connection closed before length")); }
        len_bytes.push(b[0]);
        if (b[0] & 0x80) == 0 { break; }
        if len_bytes.len() == 5 { return Err(anyhow!("length varint too long")); }
    }
    let (payload_len, _) = read_varint(&len_bytes, 0)?; // reuse logic
    if payload_len < 0 { return Err(anyhow!("negative length")); }
    let payload_len = payload_len as usize;
    if payload_len > MAX_HANDSHAKE_PACKET { return Err(anyhow!("handshake too large ({} > {})", payload_len, MAX_HANDSHAKE_PACKET)); }
    let mut payload = vec![0u8; payload_len];
    stream.read_exact(&mut payload).await?;
    // Combine length + payload for downstream parser which expects both.
    let mut full = len_bytes;
    full.extend_from_slice(&payload);
    Ok(full)
}

// Parse VarInt length-prefixed packet: after length the first VarInt is packet id which for handshake is 0x00 in state=handshaking.
// The structure of handshake (modern):
// packet id (VarInt) = 0
// protocol version (VarInt)
// server address (String with VarInt length) -- may include domain + optional null + FML marker etc
// server port (Unsigned Short)
// next state (VarInt)
pub fn parse_handshake_server_address(data: &[u8]) -> Result<String> {
    let (packet_length, mut idx) = read_varint(data, 0)?; // total payload length
    if packet_length as usize + idx != data.len() { return Err(anyhow!("length mismatch")); }
    let (packet_id, ni) = read_varint(data, idx)?; idx = ni;
    if packet_id != 0 { return Err(anyhow!("not a handshake packet id={packet_id}")); }
    let (_proto, ni2) = read_varint(data, idx)?; idx = ni2;
    let (addr, _after_addr) = read_mc_string(data, idx)?;
    // We don't need further fields for routing.
    Ok(addr)
}

pub fn read_varint(bytes: &[u8], mut idx: usize) -> Result<(i32, usize)> {
    let mut num = 0i32;
    let mut shift = 0u32;
    loop {
        if idx >= bytes.len() { return Err(anyhow!("unexpected eof reading varint")); }
        let b = bytes[idx]; idx += 1;
        num |= ((b & 0x7F) as i32) << shift;
        if (b & 0x80) == 0 { break; }
        shift += 7;
        if shift >= 35 { return Err(anyhow!("varint too large")); }
    }
    Ok((num, idx))
}

pub fn read_mc_string(bytes: &[u8], idx: usize) -> Result<(String, usize)> {
    let (len, mut i) = read_varint(bytes, idx)?;
    if len < 0 { return Err(anyhow!("negative string length")); }
    let len = len as usize;
    if i + len > bytes.len() { return Err(anyhow!("string length out of bounds")); }
    let s = std::str::from_utf8(&bytes[i..i + len]).context("utf8")?.to_string();
    i += len;
    Ok((s, i))
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_read_varint_single_byte() {
        let data = [0x7F];
        let (val, idx) = read_varint(&data, 0).unwrap();
        assert_eq!(val, 127);
        assert_eq!(idx, 1);
    }

    #[test]
    fn test_read_varint_multi_byte() {
        let data = [0x80, 0x01];
        let (val, idx) = read_varint(&data, 0).unwrap();
        assert_eq!(val, 128);
        assert_eq!(idx, 2);
    }

    #[test]
    fn test_read_varint_too_long() {
        let data = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80];
        assert!(read_varint(&data, 0).is_err());
    }

    #[test]
    fn test_read_varint_eof() {
        let data = [0x80];
        assert!(read_varint(&data, 0).is_err());
    }

    #[test]
    fn test_read_mc_string() {
        let mut data = vec![];
        data.extend_from_slice(&[5]); // len 5
        data.extend_from_slice(b"hello");
        let (s, idx) = read_mc_string(&data, 0).unwrap();
        assert_eq!(s, "hello");
        assert_eq!(idx, 6);
    }

    #[test]
    fn test_read_mc_string_negative_len() {
        let data = [0x80, 0x80, 0x80, 0x80, 0x08]; // negative varint
        assert!(read_mc_string(&data, 0).is_err());
    }

    #[test]
    fn test_read_mc_string_out_of_bounds() {
        let data = [0x05, b'h', b'e']; // len 5 but only 3 bytes
        assert!(read_mc_string(&data, 0).is_err());
    }

    #[test]
    fn test_parse_handshake_server_address() {
        // Construct a sample handshake packet
        // Length: 17 -> 0x11
        // Packet id: 0 -> 0x00
        // Proto: 47 -> 0x2F
        // Addr len: 11 -> 0x0B
        // Addr: "example.com"
        // Port: 25565 -> 0x63 0xDD
        // Next state: 1 -> 0x01
        let mut data = vec![];
        data.push(0x11); // length
        data.push(0x00); // packet id
        data.push(0x2F); // proto
        data.push(0x0B); // addr len
        data.extend_from_slice(b"example.com");
        data.extend_from_slice(&[0x63, 0xDD]); // port
        data.push(0x01); // next state
        let addr = parse_handshake_server_address(&data).unwrap();
        assert_eq!(addr, "example.com");
    }

    #[test]
    fn test_parse_handshake_invalid_packet_id() {
        let data = [0x02, 0x01]; // length 2, packet id 1
        assert!(parse_handshake_server_address(&data).is_err());
    }

    #[test]
    fn test_parse_handshake_length_mismatch() {
        let data = [0x05, 0x00, 0x2F]; // length 5 but data shorter
        assert!(parse_handshake_server_address(&data).is_err());
    }
}
