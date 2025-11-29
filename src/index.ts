#!/usr/bin/env node
import { ClientStateManager, type PacketMetadata } from './packet.js';
import readline from 'readline';

function getArgOrExit(i: number, name: string) {
  const arg = process.argv[i];
  if (!arg) {
    console.error(`Missing required argument ${name}`);
    process.exit(1);
  }
  return arg;
}

const rl = readline.createInterface({
  input: process.stdin,
  terminal: false,
});


const privateKeyFilePath = getArgOrExit(2, "<private-key-pkcs8-file>");
const SERVER_PORT = 25565;
const clientStateManager = new ClientStateManager(privateKeyFilePath);
// tshark -Y "tcp.payload > 0 and not tcp.analysis.retransmission and not tcp.analysis.out_of_order" -T fields -e frame.number -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport -e tcp.payload -r packets.pcapng
rl.on('line', (line: string) => {
  const [packetNumber, srcIp, srcPort, dstIp, dstPort, payloadHex] = line.split('\t');
  const clientIp = +dstPort! === SERVER_PORT ? srcIp : dstIp;
  const clientPort = +dstPort! === SERVER_PORT ? srcPort : dstPort;
  const source = `${clientIp}:${clientPort}`;
  const pipeline = clientStateManager.getPipeline(source);

  if (!payloadHex) return;

  const buf = Buffer.from(payloadHex, 'hex');
  const direction = Number(dstPort) === SERVER_PORT ? 'SERVERBOUND' : 'CLIENTBOUND';
  const packetMetadata: PacketMetadata = { seq: packetNumber ? +packetNumber : -1, direction, source };
  pipeline.pipeline.read(pipeline, buf, packetMetadata);
});