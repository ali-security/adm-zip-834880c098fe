"use strict";

const { expect } = require("chai");
const zlib = require("zlib");
const Zip = require("../adm-zip");
const Utils = require("../util");

// Regression test for GHSA-c6fg-446q-cg94:
// the synchronous getData() path caps inflation at the entry's declared
// uncompressed size (zlib maxOutputLength), but getDataAsync() streamed through
// zlib.createInflateRaw(), which ignores maxOutputLength. A crafted archive that
// declares a tiny size for a highly compressible payload therefore inflated
// without limit through the async API. The async path must enforce the same cap
// and report the failure through the callback.

const u16 = (n) => {
    const b = Buffer.alloc(2);
    b.writeUInt16LE(n >>> 0);
    return b;
};
const u32 = (n) => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(n >>> 0);
    return b;
};

// Build a single-entry DEFLATED zip carrying `compressed` bytes, declaring
// `declaredSize` uncompressed bytes and the given crc in both headers.
function craftDeflated(declaredSize, compressed, crc) {
    const name = Buffer.from("a");
    const method = 8; // DEFLATED
    const lfh = Buffer.concat([
        u32(0x04034b50),
        u16(20),
        u16(0),
        u16(method),
        u16(0),
        u16(0),
        u32(crc),
        u32(compressed.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        name,
        compressed
    ]);
    const cd = Buffer.concat([
        u32(0x02014b50),
        u16(20),
        u16(20),
        u16(0),
        u16(method),
        u16(0),
        u16(0),
        u32(crc),
        u32(compressed.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        u16(0),
        u16(0),
        u16(0),
        u32(0),
        u32(0),
        name
    ]);
    const eocd = Buffer.concat([u32(0x06054b50), u16(0), u16(0), u16(1), u16(1), u32(cd.length), u32(lfh.length), u16(0)]);
    return Buffer.concat([lfh, cd, eocd]);
}

// A highly compressible payload (a few KB compressed) with a valid crc, so the
// only thing standing between it and the caller is the declared-size cap.
const BOMB_PAYLOAD = Buffer.alloc(2 * 1024 * 1024, 0x41);
const BOMB_COMPRESSED = zlib.deflateRawSync(BOMB_PAYLOAD);
const BOMB_CRC = Utils.crc32(BOMB_PAYLOAD);

describe("getDataAsync output cap - GHSA-c6fg-446q-cg94", () => {
    it("rejects a DEFLATED entry that inflates beyond its declared size", (done) => {
        const zip = new Zip(craftDeflated(1024, BOMB_COMPRESSED, BOMB_CRC));
        zip.getEntries()[0].getDataAsync(function (data, err) {
            try {
                expect(err, "async inflation past the declared size must fail").to.be.an("error");
                expect(err.message).to.match(/exceeds the declared uncompressed size/);
                expect(data.length, "no inflated data may be handed back").to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("rejects a DEFLATED entry that declares an uncompressed size of 0", (done) => {
        const zip = new Zip(craftDeflated(0, BOMB_COMPRESSED, BOMB_CRC));
        zip.getEntries()[0].getDataAsync(function (data, err) {
            try {
                expect(err, "a declared size of 0 must not disable the cap").to.be.an("error");
                expect(err.message).to.match(/exceeds the declared uncompressed size/);
                expect(data.length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("surfaces the cap error through readFileAsync and readAsTextAsync", (done) => {
        const zip = new Zip(craftDeflated(1024, BOMB_COMPRESSED, BOMB_CRC));
        zip.readFileAsync("a", function (data, err) {
            try {
                expect(err).to.be.an("error");
                expect(data.length).to.equal(0);
            } catch (e) {
                return done(e);
            }
            zip.readAsTextAsync("a", function (text, err2) {
                try {
                    expect(err2).to.be.an("error");
                    expect(err2.message).to.match(/exceeds the declared uncompressed size/);
                    done();
                } catch (e) {
                    done(e);
                }
            });
        });
    });

    it("reports a malformed deflate stream through the callback instead of throwing", (done) => {
        // 0xff starts a final block of the reserved type 3 -> zlib Z_DATA_ERROR
        const zip = new Zip(craftDeflated(16, Buffer.from([0xff, 0xff, 0xff, 0xff]), 0));
        zip.getEntries()[0].getDataAsync(function (data, err) {
            try {
                expect(err).to.be.an("error");
                expect(data.length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("still inflates a legitimate DEFLATED entry asynchronously", (done) => {
        const payload = Buffer.from("hello world ".repeat(5000));
        const zip = new Zip();
        zip.addFile("d.txt", payload);
        const round = new Zip(zip.toBuffer());
        const entry = round.getEntry("d.txt");
        expect(entry.header.method).to.equal(8);
        entry.getDataAsync(function (data, err) {
            try {
                expect(err).to.equal(undefined);
                expect(data.equals(payload)).to.equal(true);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("still inflates a legitimate empty DEFLATED entry asynchronously", (done) => {
        const empty = Buffer.alloc(0);
        const zip = new Zip(craftDeflated(0, zlib.deflateRawSync(empty), Utils.crc32(empty)));
        const entry = zip.getEntries()[0];
        expect(entry.getData().length).to.equal(0);
        entry.getDataAsync(function (data, err) {
            try {
                expect(err).to.equal(undefined);
                expect(data.length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });
});
