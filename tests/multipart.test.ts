// Copyright (c) 2025 Michael Hart: https://github.com/michaelhart/meshcore-decoder
// MIT License

import { MeshCorePacketDecoder, PayloadType, AckPayload, MultipartPayload } from '../src';

// Direct Multipart packets with one hop (AA)
const MULTI_ACK_PACKET = '2A01AA1311223344'; // 1 remaining, Ack
const OTHER_PART_PACKET = '2A01AA22C0FFEE'; // 2 remaining, TextMessage

describe('Multipart Packet Decoding', () => {
  it('should decode a multipart Ack', () => {
    const packet = MeshCorePacketDecoder.decode(MULTI_ACK_PACKET);
    const payload = packet.payload.decoded as MultipartPayload;

    expect(packet.isValid).toBe(true);
    expect(packet.path).toEqual(['AA']);
    expect(payload.type).toBe(PayloadType.Multipart);
    expect(payload.isValid).toBe(true);
    expect(payload.remaining).toBe(1);
    expect(payload.partType).toBe(PayloadType.Ack);
    expect(payload.partData).toBe('11223344');
    expect((payload.decodedPart as AckPayload).checksum).toBe('11223344');
  });

  it('should keep the raw data of other part types', () => {
    const payload = MeshCorePacketDecoder.decode(OTHER_PART_PACKET).payload.decoded as MultipartPayload;

    expect(payload.isValid).toBe(true);
    expect(payload.remaining).toBe(2);
    expect(payload.partType).toBe(PayloadType.TextMessage);
    expect(payload.partData).toBe('C0FFEE');
    expect(payload.decodedPart).toBeNull();
  });

  it('should break the payload down into segments', () => {
    const segmentsOf = (hex: string) =>
      MeshCorePacketDecoder.analyzeStructure(hex).payload.segments.map(s => [s.name, s.startByte, s.endByte, s.value]);

    expect(segmentsOf(MULTI_ACK_PACKET)).toEqual([
      ['Multipart Sequence', 0, 0, '13'],
      ['Checksum', 1, 4, '11223344']
    ]);
    expect(segmentsOf(OTHER_PART_PACKET)).toEqual([
      ['Multipart Sequence', 0, 0, '22'],
      ['Part Data', 1, 3, 'C0FFEE']
    ]);
  });

  it('should report a truncated Ack part', () => {
    const payload = MeshCorePacketDecoder.decode('2A01AA03112233').payload.decoded as MultipartPayload;

    expect(payload.isValid).toBe(false);
    expect(payload.errors).toEqual(['Ack payload too short (minimum 4 bytes for checksum)']);
  });

  it('should report a payload that is too short', () => {
    const payload = MeshCorePacketDecoder.decode('2A01AA0311').payload.decoded as MultipartPayload;

    expect(payload.isValid).toBe(false);
    expect(payload.errors).toEqual(['Multipart payload too short (minimum 3 bytes: sequence byte + part data)']);
  });
});
