// Copyright (c) 2025 Michael Hart: https://github.com/michaelhart/meshcore-decoder
// MIT License

import { createCipheriv, createHmac } from 'crypto';
import { MeshCorePacketDecoder, ChannelCrypto, PayloadType, GroupDataPayload } from '../src';

const CHANNEL_KEY = '8b3387e9c5cdea6ac9e5edbaa115cd72'; // MeshCore's default public channel

// Build a flood GroupData packet the way the firmware does (Utils::encryptThenMAC)
function buildPacket(plaintext: Buffer): string {
  const key = Buffer.from(CHANNEL_KEY, 'hex');
  const padded = Buffer.alloc(Math.ceil(plaintext.length / 16) * 16);
  plaintext.copy(padded);

  const cipher = createCipheriv('aes-128-ecb', key, null).setAutoPadding(false);
  const ciphertext = Buffer.concat([cipher.update(padded), cipher.final()]);
  const mac = createHmac('sha256', Buffer.concat([key, Buffer.alloc(16)])).update(ciphertext).digest().subarray(0, 2);
  const channelHash = Buffer.from(ChannelCrypto.calculateChannelHash(CHANNEL_KEY), 'hex');

  return Buffer.concat([Buffer.from('1900', 'hex'), channelHash, mac, ciphertext]).toString('hex');
}

describe('GroupData Packet Decoding', () => {
  const keyStore = MeshCorePacketDecoder.createKeyStore({ channelSecrets: [CHANNEL_KEY] });
  const packetHex = buildPacket(Buffer.from('FFFF03A1B2C3', 'hex')); // type 0xFFFF, 3 bytes

  it('should decode the encrypted fields without a key', () => {
    const packet = MeshCorePacketDecoder.decode(packetHex);
    const payload = packet.payload.decoded as GroupDataPayload;

    expect(packet.isValid).toBe(true);
    expect(payload.type).toBe(PayloadType.GroupData);
    expect(payload.isValid).toBe(true);
    expect(payload.channelHash).toBe('11');
    expect(payload.cipherMac).toBe(packetHex.slice(6, 10).toUpperCase());
    expect(payload.ciphertext).toBe(packetHex.slice(10).toUpperCase());
    expect(payload.ciphertextLength).toBe(16);
    expect(payload.decrypted).toBeUndefined();
  });

  it('should decrypt with the channel key and drop the block padding', () => {
    const payload = MeshCorePacketDecoder.decode(packetHex, { keyStore }).payload.decoded as GroupDataPayload;

    expect(payload.decrypted).toEqual({ dataType: 0xFFFF, dataLength: 3, data: 'A1B2C3' });
  });

  it('should read the data type as little endian', () => {
    const hex = buildPacket(Buffer.from('010200', 'hex'));
    const payload = MeshCorePacketDecoder.decode(hex, { keyStore }).payload.decoded as GroupDataPayload;

    expect(payload.decrypted).toEqual({ dataType: 0x0201, dataLength: 0, data: '' });
  });

  it('should not return decrypted data when the MAC does not match', () => {
    const tampered = packetHex.slice(0, -2) + (packetHex.endsWith('00') ? '01' : '00');
    const payload = MeshCorePacketDecoder.decode(tampered, { keyStore }).payload.decoded as GroupDataPayload;

    expect(payload.decrypted).toBeUndefined();
  });

  it('should not return decrypted data when the length field overruns the content', () => {
    const hex = buildPacket(Buffer.from('FFFF20A1B2C3', 'hex'));
    const payload = MeshCorePacketDecoder.decode(hex, { keyStore }).payload.decoded as GroupDataPayload;

    expect(payload.decrypted).toBeUndefined();
  });

  it('should break the payload down into segments', () => {
    const structure = MeshCorePacketDecoder.analyzeStructure(packetHex);

    expect(structure.payload.type).toBe('GroupData');
    expect(structure.payload.segments.map(s => [s.name, s.startByte, s.endByte])).toEqual([
      ['Channel Hash', 0, 0],
      ['Cipher MAC', 1, 2],
      ['Ciphertext', 3, 18]
    ]);
  });

  it('should report a payload that is too short', () => {
    const payload = MeshCorePacketDecoder.decode('190011AA').payload.decoded as GroupDataPayload;

    expect(payload.isValid).toBe(false);
    expect(payload.errors).toEqual(['GroupData payload too short (need at least channel_hash(1) + MAC(2))']);
  });
});
