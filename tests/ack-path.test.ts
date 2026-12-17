// Copyright (c) 2025 Michael Hart: https://github.com/michaelhart/meshcore-decoder
// MIT License

import { MeshCorePacketDecoder, PayloadType, AckPayload, PathPayload } from '../src';

const ACK_PACKET = '0D04B891647EBB40BA70';
const PATH_PACKET = '2105F464C77E411279399EFE1942B8A3FFA10F54D9C602FF2C8CF4';
const MULTIBYTE_ACK_PACKET = '0E41AABB11223344';

describe('Ack/Path Packet Decoding', () => {
  describe('Ack Packet', () => {
    it('should decode Ack packet structure correctly', () => {
      const result = MeshCorePacketDecoder.decode(ACK_PACKET);
      
      expect(result.isValid).toBe(true);
      expect(result.payloadType).toBe(PayloadType.Ack);
      expect(result.pathLength).toBe(4);
      
      if (result.payload.decoded && 'type' in result.payload.decoded && result.payload.decoded.type === PayloadType.Ack) {
        const ackPayload = result.payload.decoded as AckPayload;
        
        expect(ackPayload.isValid).toBe(true);
        
        // Validate Ack payload structure with hex breakdown
        expect(ackPayload.checksum).toBe('BB40BA70'); // Bytes 0-3: CRC checksum as hex
      } else {
        fail('Ack payload not decoded correctly');
      }
    });

    it('should decode packet-level multi-byte paths correctly', () => {
      const result = MeshCorePacketDecoder.decode(MULTIBYTE_ACK_PACKET);

      expect(result.isValid).toBe(true);
      expect(result.payloadType).toBe(PayloadType.Ack);
      expect(result.pathLength).toBe(1);
      expect(result.pathHashSize).toBe(2);
      expect(result.path).toEqual(['AABB']);

      if (result.payload.decoded && 'type' in result.payload.decoded && result.payload.decoded.type === PayloadType.Ack) {
        const ackPayload = result.payload.decoded as AckPayload;
        expect(ackPayload.isValid).toBe(true);
        expect(ackPayload.checksum).toBe('11223344');
      } else {
        fail('Ack payload not decoded correctly');
      }
    });
  });

  describe('Path Packet', () => {
    it('should decode Path packet structure correctly', () => {
      const result = MeshCorePacketDecoder.decode(PATH_PACKET);
      
      expect(result.isValid).toBe(true);
      expect(result.payloadType).toBe(PayloadType.Path);
      expect(result.pathLength).toBe(5); // 5 bytes in packet-level path
      expect(result.path).toEqual(['F4', '64', 'C7', '7E', '41']); // Packet-level path data
      expect(result.messageHash).toBe('A574CE1D');
      expect(result.totalBytes).toBe(27);
      
      if (result.payload.decoded && 'type' in result.payload.decoded && result.payload.decoded.type === PayloadType.Path) {
        const pathPayload = result.payload.decoded as PathPayload;
        
        expect(pathPayload.isValid).toBe(true);
        
        // Returned paths are encrypted, with the same envelope as Request and Response
        expect(pathPayload.destinationHash).toBe('12'); // Byte 0
        expect(pathPayload.sourceHash).toBe('79'); // Byte 1
        expect(pathPayload.cipherMac).toBe('399E'); // Bytes 2-3
        expect(pathPayload.ciphertext).toBe('FE1942B8A3FFA10F54D9C602FF2C8CF4'); // Bytes 4-19: one AES block
        expect(pathPayload.ciphertextLength).toBe(16);
        expect(pathPayload.decrypted).toBeUndefined();
      } else {
        fail('Path payload not decoded correctly');
      }
    });

    it('should break the payload down into segments', () => {
      const structure = MeshCorePacketDecoder.analyzeStructure(PATH_PACKET);

      expect(structure.payload.segments.map(s => [s.name, s.startByte, s.endByte, s.value])).toEqual([
        ['Destination Hash', 0, 0, '12'],
        ['Source Hash', 1, 1, '79'],
        ['Cipher MAC', 2, 3, '399E'],
        ['Ciphertext', 4, 19, 'FE1942B8A3FFA10F54D9C602FF2C8CF4']
      ]);
    });

    it('should report a Path payload that is too short', () => {
      const result = MeshCorePacketDecoder.decode('2100127939');
      const pathPayload = result.payload.decoded as PathPayload;

      expect(pathPayload.type).toBe(PayloadType.Path);
      expect(pathPayload.isValid).toBe(false);
      expect(pathPayload.errors).toEqual(['Path payload too short (minimum 4 bytes: dest + source + MAC)']);
    });
  });
});
