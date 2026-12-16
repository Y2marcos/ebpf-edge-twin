//! The subset of MQTT-SN v1.2 the agent and the store speak over UDP:
//! CONNECT/CONNACK, REGISTER/REGACK, PUBLISH (QoS 1)/PUBACK, PINGREQ/PINGRESP
//! and DISCONNECT. One PUBLISH carries one encoded [`crate::Batch`].

/// PUBLISH and REGISTER return codes.
pub mod rc {
    pub const ACCEPTED: u8 = 0x00;
    /// Used by the store for a batch whose predecessor has not arrived yet:
    /// the client sends it again later.
    pub const CONGESTION: u8 = 0x01;
    pub const INVALID_TOPIC: u8 = 0x02;
    /// Used by the store for batches it refuses (bad signature, bad format).
    pub const NOT_SUPPORTED: u8 = 0x03;
}

const CONNECT: u8 = 0x04;
const CONNACK: u8 = 0x05;
const REGISTER: u8 = 0x0A;
const REGACK: u8 = 0x0B;
const PUBLISH: u8 = 0x0C;
const PUBACK: u8 = 0x0D;
const PINGREQ: u8 = 0x16;
const PINGRESP: u8 = 0x17;
const DISCONNECT: u8 = 0x18;

const FLAG_CLEAN_SESSION: u8 = 0x04;
const QOS_SHIFT: u8 = 5;
const PROTOCOL_ID: u8 = 0x01;

/// Bytes a PUBLISH adds around its data (3-byte length form).
pub const PUBLISH_OVERHEAD: usize = 9;
/// Largest datagram MQTT-SN can describe (3-byte length form).
pub const MAX_PACKET: usize = 65_535;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Packet<'a> {
    Connect { clean: bool, duration_s: u16, client_id: &'a str },
    Connack { rc: u8 },
    Register { topic_id: u16, msg_id: u16, topic: &'a str },
    Regack { topic_id: u16, msg_id: u16, rc: u8 },
    Publish { qos: u8, topic_id: u16, msg_id: u16, data: &'a [u8] },
    Puback { topic_id: u16, msg_id: u16, rc: u8 },
    Pingreq,
    Pingresp,
    Disconnect,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MqttSnError {
    Truncated,
    BadLength,
    TooLarge,
    Unsupported(u8),
    BadUtf8,
}

impl core::fmt::Display for MqttSnError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            MqttSnError::Truncated => write!(f, "truncated MQTT-SN packet"),
            MqttSnError::BadLength => write!(f, "MQTT-SN length does not match the datagram"),
            MqttSnError::TooLarge => write!(f, "MQTT-SN packet larger than 65535 bytes"),
            MqttSnError::Unsupported(t) => write!(f, "unsupported MQTT-SN message type 0x{t:02x}"),
            MqttSnError::BadUtf8 => write!(f, "MQTT-SN string is not UTF-8"),
        }
    }
}

impl std::error::Error for MqttSnError {}

impl<'a> Packet<'a> {
    pub fn encode(&self) -> Result<Vec<u8>, MqttSnError> {
        let mut body = Vec::new();
        let ty = match self {
            Packet::Connect { clean, duration_s, client_id } => {
                body.push(if *clean { FLAG_CLEAN_SESSION } else { 0 });
                body.push(PROTOCOL_ID);
                body.extend_from_slice(&duration_s.to_be_bytes());
                body.extend_from_slice(client_id.as_bytes());
                CONNECT
            }
            Packet::Connack { rc } => {
                body.push(*rc);
                CONNACK
            }
            Packet::Register { topic_id, msg_id, topic } => {
                body.extend_from_slice(&topic_id.to_be_bytes());
                body.extend_from_slice(&msg_id.to_be_bytes());
                body.extend_from_slice(topic.as_bytes());
                REGISTER
            }
            Packet::Regack { topic_id, msg_id, rc } => {
                body.extend_from_slice(&topic_id.to_be_bytes());
                body.extend_from_slice(&msg_id.to_be_bytes());
                body.push(*rc);
                REGACK
            }
            Packet::Publish { qos, topic_id, msg_id, data } => {
                body.push((qos & 0b11) << QOS_SHIFT); // topic id type 0: registered id
                body.extend_from_slice(&topic_id.to_be_bytes());
                body.extend_from_slice(&msg_id.to_be_bytes());
                body.extend_from_slice(data);
                PUBLISH
            }
            Packet::Puback { topic_id, msg_id, rc } => {
                body.extend_from_slice(&topic_id.to_be_bytes());
                body.extend_from_slice(&msg_id.to_be_bytes());
                body.push(*rc);
                PUBACK
            }
            Packet::Pingreq => PINGREQ,
            Packet::Pingresp => PINGRESP,
            Packet::Disconnect => DISCONNECT,
        };
        let mut out = Vec::with_capacity(body.len() + 4);
        if body.len() + 2 <= 255 {
            out.push((body.len() + 2) as u8);
        } else if body.len() + 4 <= MAX_PACKET {
            out.push(0x01);
            out.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
        } else {
            return Err(MqttSnError::TooLarge);
        }
        out.push(ty);
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn decode(buf: &'a [u8]) -> Result<Self, MqttSnError> {
        let (len, hdr) = match buf.first() {
            None => return Err(MqttSnError::Truncated),
            Some(0x01) => {
                if buf.len() < 3 {
                    return Err(MqttSnError::Truncated);
                }
                (u16::from_be_bytes([buf[1], buf[2]]) as usize, 3)
            }
            Some(&l) => (l as usize, 1),
        };
        if len != buf.len() || len < hdr + 1 {
            return Err(MqttSnError::BadLength);
        }
        let ty = buf[hdr];
        let b = &buf[hdr + 1..];
        let need = |n: usize| if b.len() < n { Err(MqttSnError::Truncated) } else { Ok(()) };
        let u16_at = |o: usize| u16::from_be_bytes([b[o], b[o + 1]]);
        let text = |s: &'a [u8]| core::str::from_utf8(s).map_err(|_| MqttSnError::BadUtf8);
        Ok(match ty {
            CONNECT => {
                need(4)?;
                Packet::Connect { clean: b[0] & FLAG_CLEAN_SESSION != 0, duration_s: u16_at(2), client_id: text(&b[4..])? }
            }
            CONNACK => {
                need(1)?;
                Packet::Connack { rc: b[0] }
            }
            REGISTER => {
                need(4)?;
                Packet::Register { topic_id: u16_at(0), msg_id: u16_at(2), topic: text(&b[4..])? }
            }
            REGACK => {
                need(5)?;
                Packet::Regack { topic_id: u16_at(0), msg_id: u16_at(2), rc: b[4] }
            }
            PUBLISH => {
                need(5)?;
                Packet::Publish { qos: (b[0] >> QOS_SHIFT) & 0b11, topic_id: u16_at(1), msg_id: u16_at(3), data: &b[5..] }
            }
            PUBACK => {
                need(5)?;
                Packet::Puback { topic_id: u16_at(0), msg_id: u16_at(2), rc: b[4] }
            }
            PINGREQ => Packet::Pingreq,
            PINGRESP => Packet::Pingresp,
            DISCONNECT => Packet::Disconnect,
            other => return Err(MqttSnError::Unsupported(other)),
        })
    }
}

/// Identity hint the store sends in a DTLS handshake (`mqttsn+dtls://`).
pub const DTLS_PSK_HINT: &[u8] = b"edge-twin mqtt-sn";

/// Bytes DTLS 1.2 with AES-128-GCM adds to a datagram: record header (13),
/// explicit nonce (8) and authentication tag (16).
pub const DTLS_OVERHEAD: usize = 37;

/// A gateway's DTLS pre-shared key: HMAC-SHA256 under its uplink token of a
/// fixed label, so the token itself keys nothing but batch signatures. The
/// PSK identity is the gateway id in hex.
pub fn dtls_psk(token: &[u8]) -> Vec<u8> {
    use hmac::Mac;
    let mut m = hmac::Hmac::<sha2::Sha256>::new_from_slice(token).expect("any key length");
    m.update(b"edge-twin/mqtt-sn/dtls-psk/v1");
    m.finalize().into_bytes().to_vec()
}

/// MQTT-SN message id for a batch (never 0).
pub fn msg_id_for(batch_id: u64) -> u16 {
    (batch_id % 65_535) as u16 + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let big = vec![0xAB; 1_000];
        let packets = [
            Packet::Connect { clean: true, duration_s: 30, client_id: "00c0ffee00000002" },
            Packet::Connack { rc: rc::ACCEPTED },
            Packet::Register { topic_id: 0, msg_id: 7, topic: "edge/00c0ffee00000002/batches" },
            Packet::Regack { topic_id: 1, msg_id: 7, rc: rc::ACCEPTED },
            Packet::Publish { qos: 1, topic_id: 1, msg_id: 9, data: b"short" },
            Packet::Publish { qos: 1, topic_id: 1, msg_id: 10, data: &big },
            Packet::Puback { topic_id: 1, msg_id: 10, rc: rc::CONGESTION },
            Packet::Pingreq,
            Packet::Pingresp,
            Packet::Disconnect,
        ];
        for p in &packets {
            let enc = p.encode().unwrap();
            assert_eq!(&Packet::decode(&enc).unwrap(), p);
        }
        // Short form below 256 bytes, 3-byte form above.
        assert_eq!(Packet::Pingreq.encode().unwrap(), [2, PINGREQ]);
        let enc = Packet::Publish { qos: 1, topic_id: 1, msg_id: 10, data: &big }.encode().unwrap();
        assert_eq!(enc.len(), big.len() + PUBLISH_OVERHEAD);
        assert_eq!(enc[0], 0x01);
    }

    #[test]
    fn rejects_malformed() {
        assert_eq!(Packet::decode(&[]), Err(MqttSnError::Truncated));
        assert_eq!(Packet::decode(&[5, PUBACK, 0, 1]), Err(MqttSnError::BadLength));
        assert_eq!(Packet::decode(&[3, 0x99, 0]), Err(MqttSnError::Unsupported(0x99)));
        assert_eq!(Packet::decode(&[4, PUBACK, 0, 1]), Err(MqttSnError::Truncated));
        let huge = vec![0; MAX_PACKET];
        assert_eq!(Packet::Publish { qos: 1, topic_id: 1, msg_id: 1, data: &huge }.encode(), Err(MqttSnError::TooLarge));
        assert_eq!(msg_id_for(0), 1);
        assert_eq!(msg_id_for(65_534), 65_535);
        assert_eq!(msg_id_for(65_535), 1);
    }

    #[test]
    fn dtls_keys_differ_per_token_and_from_the_token() {
        let a = dtls_psk(b"correct-horse-battery-staple");
        assert_eq!(a.len(), 32);
        assert_eq!(a, dtls_psk(b"correct-horse-battery-staple"));
        assert_ne!(a, dtls_psk(b"correct-horse-battery-stapler"));
        assert_ne!(&a[..], &b"correct-horse-battery-staple"[..]);
    }
}
