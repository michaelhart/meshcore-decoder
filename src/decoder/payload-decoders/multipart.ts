// Copyright (c) 2025 Michael Hart: https://github.com/michaelhart/meshcore-decoder
// MIT License

import { MultipartPayload } from '../../types/payloads';
import { PayloadSegment } from '../../types/packet';
import { PayloadType, PayloadVersion } from '../../types/enums';
import { byteToHex, bytesToHex } from '../../utils/hex';
import { getPayloadTypeName } from '../../utils/enum-names';
import { AckPayloadDecoder } from './ack';

export class MultipartPayloadDecoder {
  static decode(payload: Uint8Array, options?: { includeSegments?: boolean; segmentOffset?: number }): MultipartPayload & { segments?: PayloadSegment[] } | null {
    try {
      // Based on MeshCore Mesh.cpp (createMultiAck / PAYLOAD_TYPE_MULTIPART) - Multipart payload structure:
      // - sequence byte (1 byte): bits 7:4 = packets remaining, bits 3:0 = payload type of this part
      // - part data (rest of payload)
      const segmentOffset = options?.segmentOffset || 0;

      if (payload.length < 3) {
        const result: MultipartPayload & { segments?: PayloadSegment[] } = {
          type: PayloadType.Multipart,
          version: PayloadVersion.Version1,
          isValid: false,
          errors: ['Multipart payload too short (minimum 3 bytes: sequence byte + part data)'],
          remaining: 0,
          partType: PayloadType.RawCustom,
          partData: '',
          decodedPart: null
        };

        if (options?.includeSegments && payload.length > 0) {
          result.segments = [{
            name: 'Invalid Multipart Data',
            description: 'Multipart payload too short (minimum 3 bytes required)',
            startByte: segmentOffset,
            endByte: segmentOffset + payload.length - 1,
            value: bytesToHex(payload)
          }];
        }

        return result;
      }

      const remaining = payload[0] >> 4;
      const partType: PayloadType = payload[0] & 0x0F;
      const partBytes = payload.subarray(1);
      const partData = bytesToHex(partBytes);

      const result: MultipartPayload & { segments?: PayloadSegment[] } = {
        type: PayloadType.Multipart,
        version: PayloadVersion.Version1,
        isValid: true,
        remaining,
        partType,
        partData,
        decodedPart: null
      };

      let partSegments: PayloadSegment[] | undefined;
      if (partType === PayloadType.Ack) {
        const ack = AckPayloadDecoder.decode(partBytes, {
          includeSegments: options?.includeSegments,
          segmentOffset: segmentOffset + 1
        });
        if (ack) {
          partSegments = ack.segments;
          delete ack.segments;
          result.decodedPart = ack;
          if (!ack.isValid) {
            result.isValid = false;
            result.errors = ack.errors;
          }
        }
      }

      if (options?.includeSegments) {
        result.segments = [
          {
            name: 'Multipart Sequence',
            description: `${remaining} more packet${remaining !== 1 ? 's' : ''} to follow, carrying ${getPayloadTypeName(partType)}`,
            startByte: segmentOffset,
            endByte: segmentOffset,
            value: byteToHex(payload[0])
          },
          ...(partSegments || [{
            name: 'Part Data',
            description: `${getPayloadTypeName(partType)} payload data`,
            startByte: segmentOffset + 1,
            endByte: segmentOffset + payload.length - 1,
            value: partData
          }])
        ];
      }

      return result;
    } catch (error) {
      return {
        type: PayloadType.Multipart,
        version: PayloadVersion.Version1,
        isValid: false,
        errors: [error instanceof Error ? error.message : 'Failed to decode Multipart payload'],
        remaining: 0,
        partType: PayloadType.RawCustom,
        partData: '',
        decodedPart: null
      };
    }
  }
}
