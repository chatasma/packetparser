import crypto, { Decipheriv, KeyObject } from 'crypto';
import zlib from 'zlib';
import pako from 'pako';
import fs from 'fs';
import { protocolData } from './protocolDatav47.js';

export type PacketDirection = "CLIENTBOUND" | "SERVERBOUND";

interface Packet {
    id: number;
    data: Buffer;
}

export interface PacketMetadata {
    seq: number,
    direction: PacketDirection,
    source: string
}

interface PacketProcessor {
    read(pipeline: PacketPipeline<PacketParseState>, source: Buffer, metadata: PacketMetadata): Buffer;
}

interface PacketPipeline<S> {
    pipeline: CompositePacketProcessor,
    state: S
}

interface PacketParseState {
    protocolState: string;
    publicKey: KeyObject | undefined;
    privateKey: KeyObject;
}

function readPacket(buf: Buffer): Packet {
    let offset = 0;
    const [packetId, bytesRead1] = parseVarInt(buf, offset);
    offset += bytesRead1;
    return {
        id: packetId,
        data: buf.subarray(offset)
    };
}

class SplitterPacketProcessor implements PacketProcessor {
    read(pipeline: PacketPipeline<PacketParseState>, source: Buffer, metadata: PacketMetadata): Buffer {
        const readResult = VARINT_BUFFER_UNIT_READER.readUnit(source);
        const packetLen = readResult.data;
        if (source.subarray(readResult.offset).byteLength >= packetLen) {
            return source.subarray(readResult.offset, readResult.offset + packetLen);
        } else {
            return source;
        }
    }
}

class ZlibInflatingPacketProcessor implements PacketProcessor {
    constructor(private threshold: number) { }

    read(pipeline: PacketPipeline<PacketParseState>, source: Buffer, metadata: PacketMetadata): Buffer {
        const readResult = VARINT_BUFFER_UNIT_READER.readUnit(source);
        const uncompressedLength = readResult.data;
        const dataBuffer = source.subarray(readResult.offset);
        if (uncompressedLength === 0) {
            return dataBuffer;
        } else {
            if (uncompressedLength < 256) {
                console.log("Yikes!");
            }
            return ZlibInflatingPacketProcessor.inflate(dataBuffer);
        }
    }

    private static inflate(buffer: Buffer) {
        return Buffer.from(pako.inflate(buffer));
    }
}

class AESDecryptingPacketProcessor implements PacketProcessor {
    private readonly decipherMap: Map<PacketDirection, Decipheriv> = new Map();

    constructor(private secret: Buffer) {
        this.decipherMap.set("CLIENTBOUND", crypto.createDecipheriv("aes-128-cfb8", this.secret, this.secret));
        this.decipherMap.set("SERVERBOUND", crypto.createDecipheriv("aes-128-cfb8", this.secret, this.secret));
    }

    read(pipeline: PacketPipeline<PacketParseState>, source: Buffer, metadata: PacketMetadata): Buffer {
        return this.decipherMap.get(metadata.direction)!.update(source);
    }
}

interface TaggedPacketProcessor {
    tag: string,
    processor: PacketProcessor
}
class CompositePacketProcessor implements PacketProcessor {
    private processors: TaggedPacketProcessor[] = [];

    read(pipeline: PacketPipeline<PacketParseState>, source: Buffer, metadata: PacketMetadata): Buffer {
        let buffer = source;
        for (const processor of [...this.processors]) {
            buffer = processor.processor.read(pipeline, buffer, metadata);
        }
        return buffer;
    }

    addLastProcessor(processor: PacketProcessor, tag: string,) {
        this.processors.push({ tag, processor });
    }

    addFirstProcessor(processor: PacketProcessor, tag: string) {
        this.processors.unshift({ tag, processor });
    }

    addBeforeTagged(sourceTag: string, processor: PacketProcessor, tag: string) {
        const index = this.processors.findIndex((v) => v.tag === sourceTag);
        if (index !== -1) {
            this.processors.splice(index, 0, { tag, processor });
        }
    }
}


class SelfMutatingPacketProcessor implements PacketProcessor {
    read(pipeline: PacketPipeline<PacketParseState>, source: Buffer, metadata: PacketMetadata): Buffer {
        const packet = readPacket(source);
        const direction = metadata.direction;
        if (pipeline.state.protocolState === "LOGIN" && packet.id === 0x01 && direction === "CLIENTBOUND") {
            const [_, publicKey] = encryptionRequestReader(packet.data);
            pipeline.state.publicKey = publicKey;
        } else if (pipeline.state.protocolState === "LOGIN" && packet.id === 0x01 && direction === "SERVERBOUND") {
            const [encryptedSharedSecret] = encryptionResponseReader(packet.data);
            // https://github.com/openjdk/jdk8/blob/master/jdk/src/share/classes/com/sun/crypto/provider/RSACipher.java#L114
            const sharedSecret = crypto.privateDecrypt({ key: pipeline.state.privateKey, padding: crypto.constants.RSA_PKCS1_PADDING }, encryptedSharedSecret);
            pipeline.pipeline.addFirstProcessor(new AESDecryptingPacketProcessor(sharedSecret), "decrypt");
        } else if (pipeline.state.protocolState === "LOGIN" && packet.id === 0x03 && direction === "CLIENTBOUND") {
            const [sizeThreshold] = setCompressionReader(packet.data);
            pipeline.pipeline.addBeforeTagged("logger", new ZlibInflatingPacketProcessor(sizeThreshold), "inflate");
        } else if (pipeline.state.protocolState === "HANDSHAKING" && packet.id === 0 && direction === "SERVERBOUND") {
            const [_, __, ___, intent] = handshakeReader(packet.data);
            if (intent === 2) {
                pipeline.state.protocolState = "LOGIN";
            } else if (intent === 1) {
                pipeline.state.protocolState = "STATUS";
            }
        } else if (pipeline.state.protocolState === "LOGIN" && packet.id === 2 && direction === "CLIENTBOUND") {
            pipeline.state.protocolState = "PLAY";
        }

        return source;
    }
}

class CanonicalPacketNameLoggingPacketProcessor implements PacketProcessor {
    read(pipeline: PacketPipeline<PacketParseState>, source: Buffer, metadata: PacketMetadata): Buffer {
        const packet = readPacket(source);
        const direction = metadata.direction;
        // Look up canonical name
        const name = protocolData.get(pipeline.state.protocolState)?.get(direction)?.get(packet.id) ?? `UNKNOWN_${packet.id}`;
        console.log(`(${direction}) Packet #${metadata.seq}: name=${name}`);
        return source;
    }
}

interface BufferUnitReader<U = any> {
    readUnit(buffer: Buffer): UnitBufferReadResult<U>
}

interface UnitBufferReadResult<U> {
    data: U,
    offset: number
}

class VarIntBufferUnitReader implements BufferUnitReader<number> {
    readUnit(buffer: Buffer): UnitBufferReadResult<number> {
        let num = 0;
        let shift = 0;
        let i = 0;

        while (i < buffer.length) {
            const b = buffer[i]!;
            num |= (b & 0x7f) << shift;
            shift += 7;
            i++;
            if ((b & 0x80) === 0) break;
        }

        return { data: num, offset: i };
    }
}

class DelimitedByteSequenceBufferUnitReader implements BufferUnitReader<Buffer> {
    constructor(private varIntBufferUnitReader: VarIntBufferUnitReader) { }

    readUnit(buffer: Buffer): UnitBufferReadResult<Buffer> {
        const varIntReadResult = this.varIntBufferUnitReader.readUnit(buffer);
        const seqLen = varIntReadResult.data;
        const finalOffset = varIntReadResult.offset + seqLen;
        return {
            data: buffer.subarray(varIntReadResult.offset, finalOffset),
            offset: finalOffset
        };
    }
}

class UnsignedShortBufferUnitReader implements BufferUnitReader<number> {
    readUnit(buffer: Buffer): UnitBufferReadResult<number> {
        return {
            data: buffer.subarray(0, 2).readUInt16BE(),
            offset: 2
        };
    }
}

class StringBufferUnitReader implements BufferUnitReader<string> {
    constructor(private delimitedByteSequenceBufferUnitReader: DelimitedByteSequenceBufferUnitReader) { }

    readUnit(buffer: Buffer): UnitBufferReadResult<string> {
        const readResult = this.delimitedByteSequenceBufferUnitReader.readUnit(buffer);
        return {
            data: readResult.data.toString('utf-8'),
            offset: readResult.offset
        };
    }
}

class ASN1DERSPKIPubKeyBufferUnitReader implements BufferUnitReader<KeyObject> {
    constructor(private delimitedByteSequenceBufferUnitReader: DelimitedByteSequenceBufferUnitReader) { }

    readUnit(buffer: Buffer): UnitBufferReadResult<KeyObject> {
        const readResult = this.delimitedByteSequenceBufferUnitReader.readUnit(buffer);
        const data = crypto.createPublicKey({ key: readResult.data, format: "der", type: "spki" });
        return { data, offset: readResult.offset };
    }
}

const VARINT_BUFFER_UNIT_READER = new VarIntBufferUnitReader();
const DELIMITED_BYTE_SEQUENCE_BUFFER_UNIT_READER = new DelimitedByteSequenceBufferUnitReader(VARINT_BUFFER_UNIT_READER);
const STRING_BUFFER_UNIT_READER = new StringBufferUnitReader(DELIMITED_BYTE_SEQUENCE_BUFFER_UNIT_READER);
const ASN1_DER_SPKI_PUBKEY_BUFFER_UNIT_READER = new ASN1DERSPKIPubKeyBufferUnitReader(DELIMITED_BYTE_SEQUENCE_BUFFER_UNIT_READER);
const UNSIGNED_SHORT_BUFFER_UNIT_READER = new UnsignedShortBufferUnitReader();
// Packets
const handshakeReader = sequenceElementsFromBuffer([VARINT_BUFFER_UNIT_READER, STRING_BUFFER_UNIT_READER, UNSIGNED_SHORT_BUFFER_UNIT_READER, VARINT_BUFFER_UNIT_READER]);
const encryptionRequestReader = sequenceElementsFromBuffer([STRING_BUFFER_UNIT_READER, ASN1_DER_SPKI_PUBKEY_BUFFER_UNIT_READER] as const);
const encryptionResponseReader = sequenceElementsFromBuffer([DELIMITED_BYTE_SEQUENCE_BUFFER_UNIT_READER] as const);
const setCompressionReader = sequenceElementsFromBuffer([VARINT_BUFFER_UNIT_READER] as const);

function readBuffer(buffer: Buffer, unitReaders: BufferUnitReader[]): [any[], number] {
    let results = [];
    let currentBuffer = buffer;
    let offset = 0;
    for (const unitReader of unitReaders) {
        const readResult = unitReader.readUnit(currentBuffer);
        results.push(readResult.data);
        currentBuffer = currentBuffer.subarray(readResult.offset);
        offset += readResult.offset;
    }
    return [results, offset];
}

function sequenceElementsFromBuffer<T extends readonly BufferUnitReader[]>(
    parsers: [...T]
): (buffer: Buffer) => {
    [K in keyof T]: T[K] extends BufferUnitReader<infer U> ? U : never
} {
    return (buffer: Buffer) => readBuffer(buffer, parsers)[0] as any;
}

function parseVarInt(buf: Buffer, offset = 0): [number, number] {
    let num = 0;
    let shift = 0;
    let i = offset;

    while (i < buf.length) {
        const b = buf[i]!;
        num |= (b & 0x7f) << shift;
        shift += 7;
        i++;
        if ((b & 0x80) === 0) break;
    }

    return [num, i - offset];
}

export function createPipeline(privateKey: KeyObject): PacketPipeline<PacketParseState> {
    const pipelineProcessor = new CompositePacketProcessor();
    pipelineProcessor.addLastProcessor(new SplitterPacketProcessor(), "splitter");
    pipelineProcessor.addLastProcessor(new CanonicalPacketNameLoggingPacketProcessor(), "logger");
    pipelineProcessor.addLastProcessor(new SelfMutatingPacketProcessor(), "mutator");
    return {
        pipeline: pipelineProcessor,
        state: {
            protocolState: "HANDSHAKING",
            publicKey: undefined,
            privateKey
        }
    };
}

function createPrivateKey(privateKeyPath: string): KeyObject {
    return crypto.createPrivateKey({ key: fs.readFileSync(privateKeyPath), format: "der", type: "pkcs8" });
}


export class ClientStateManager {
    private readonly clients: Map<string, PacketPipeline<PacketParseState>> = new Map();
    private readonly privateKey: KeyObject

    constructor(privateKeyPath: string) {
        this.privateKey = createPrivateKey(privateKeyPath);
    }

    public getPipeline(sourceAddress: string) : PacketPipeline<PacketParseState> {
        if (!this.clients.has(sourceAddress)) {
            const pipeline = createPipeline(this.privateKey);
            this.clients.set(sourceAddress, pipeline);
            return pipeline;
        }
        return this.clients.get(sourceAddress)!;
    }
}