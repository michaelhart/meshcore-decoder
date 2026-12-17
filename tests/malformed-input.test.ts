// Copyright (c) 2025 Michael Hart: https://github.com/michaelhart/meshcore-decoder
// MIT License

import { MeshCorePacketDecoder } from '../src';

// Flood Ack packet with the given path length byte and path size
const ackWithPath = (pathLenByte: string, pathBytes: number) =>
  '0D' + pathLenByte + 'AA'.repeat(pathBytes) + '11223344';

describe('Malformed input', () => {
  describe('Path length limit', () => {
    it.each([
      ['63 one-byte hops', '3F', 63, 63, 1],
      ['32 two-byte hops', '60', 64, 32, 2],
      ['21 three-byte hops', '95', 63, 21, 3]
    ])('should accept %s', (_name, pathLenByte, pathBytes, hops, hashSize) => {
      const hex = ackWithPath(pathLenByte, pathBytes);
      const packet = MeshCorePacketDecoder.decode(hex);

      expect(packet.isValid).toBe(true);
      expect(packet.pathLength).toBe(hops);
      expect(packet.pathHashSize).toBe(hashSize);
      expect(packet.path).toHaveLength(hops);
      expect(MeshCorePacketDecoder.validate(hex).isValid).toBe(true);
    });

    it.each([
      ['33 two-byte hops', '61', 66],
      ['22 three-byte hops', '96', 66]
    ])('should reject %s', (_name, pathLenByte, pathBytes) => {
      const hex = ackWithPath(pathLenByte, pathBytes);
      const error = 'Invalid path length byte: 66 bytes exceeds the 64-byte path limit';
      const packet = MeshCorePacketDecoder.decode(hex);

      expect(packet.isValid).toBe(false);
      expect(packet.errors).toEqual([error]);
      expect(MeshCorePacketDecoder.validate(hex)).toEqual({ isValid: false, errors: [error] });
    });
  });
});
