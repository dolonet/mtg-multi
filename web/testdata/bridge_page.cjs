// Runs the bridge page script outside a webview: argv is the script file, the
// origin of the server and the number of messages. It plays Telegram: opens
// a stream, sends the messages and prints what came back in the stream.
'use strict';

const fs = require('node:fs');
const vm = require('node:vm');

const [, , script, origin, count] = process.argv;
const listeners = {};
const received = [];
const expected = Array.from({ length: Number(count) }, (_, i) => 'message ' + i + ';').join('');

const frame = (type, stream, payload) => {
  const out = Buffer.alloc(8 + payload.length);
  out[0] = type;
  out.writeUIntBE(stream, 1, 3);
  out.writeUInt32BE(payload.length, 4);
  Buffer.from(payload).copy(out, 8);

  return new Uint8Array(out).buffer;
};

const finish = (state) => {
  process.stdout.write(JSON.stringify({ state, data: Buffer.concat(received).toString() }));
  process.exit(0);
};

const TYPES = JSON.parse(process.env.FRAME_TYPES);

const port = {
  onmessage: null,
  start() {},
  close() {},
  postMessage(value) {
    if (!(value instanceof ArrayBuffer)) {
      if (value.t === 'close') finish('closed');

      return;
    }

    const bytes = Buffer.from(value);

    for (let offset = 0; offset < bytes.length;) {
      const type = bytes[offset];
      const size = bytes.readUInt32BE(offset + 4);

      if (type === TYPES.welcome) begin();
      if (type === TYPES.data) received.push(Buffer.from(bytes.subarray(offset + 8, offset + 8 + size)));
      offset += 8 + size;
    }

    if (Buffer.concat(received).length >= expected.length) finish('done');
  },
};

let begun = false;

const begin = () => {
  if (begun) return finish('second welcome');
  begun = true;

  port.onmessage({ data: frame(TYPES.open, 1, '') });

  let next = 0;
  const send = () => {
    if (next >= Number(count)) return;
    port.onmessage({ data: frame(TYPES.data, 1, 'message ' + next++ + ';') });
    setTimeout(send, 1);
  };

  send();
};

const parent = {};

const context = {
  ArrayBuffer, Uint8Array, URL, Math, Date, JSON, Object, String, Error, Promise,
  fetch, clearTimeout, parent,
  // The pauses between retries are real in their order, not in their length.
  setTimeout: (callback, ms) => setTimeout(callback, Math.min(ms, 15000) / 100),
  location: { origin, hash: '' },
  navigator: { userAgent: 'test' },
  addEventListener: (name, callback) => { listeners[name] = callback; },
};

vm.runInNewContext(fs.readFileSync(script, 'utf8'), context);

listeners.message({
  source: parent,
  origin: 'http://127.0.0.1:4242',
  data: { t: 'tproxy-init', v: 1 },
  ports: [port],
});
port.onmessage({ data: frame(TYPES.hello, 0, [1]) });

setTimeout(() => finish('timeout'), 20000);
