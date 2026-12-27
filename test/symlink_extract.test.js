"use strict";

const { expect } = require("chai");
const fs = require("fs");
const os = require("os");
const pth = require("path");
const rimraf = require("rimraf");
const Zip = require("../adm-zip");
const Utils = require("../util");

// Regression test for CVE-2026-76845:
// extractAllTo(), extractEntryTo() and extractAllToAsync() only sanitized the
// entry name textually. When a symlink (or a Windows junction) already existed
// inside the target directory, an entry such as "link/evil.txt" was written
// through it, creating or overwriting files and folders outside the extraction
// root. Extraction must refuse any path that crosses a symlink below the target.

describe("adm-zip - extraction through a pre-existing symlink - CVE-2026-76845", () => {
    let base;
    let root;
    let outside;
    let links;

    beforeEach(() => {
        base = fs.mkdtempSync(pth.join(os.tmpdir(), "adm-zip-symlink-"));
        root = pth.join(base, "root");
        outside = pth.join(base, "outside");
        fs.mkdirSync(root);
        fs.mkdirSync(outside);
        links = [];
    });

    afterEach((done) => {
        // drop the links first so the recursive clean-up never walks through them
        links.forEach((p) => {
            try {
                fs.unlinkSync(p);
            } catch (e) {
                try {
                    fs.rmdirSync(p);
                } catch (e2) {
                    // ignore
                }
            }
        });
        rimraf(base, { glob: false }, done);
    });

    // directory link: a junction on Windows (no privilege needed), a plain symlink elsewhere
    function dirLink(ctx, target, linkPath) {
        try {
            fs.symlinkSync(target, linkPath, "junction");
        } catch (e) {
            ctx.skip();
        }
        links.push(linkPath);
    }

    // file symlinks need extra privileges on Windows: skip when they cannot be created
    function fileLink(ctx, target, linkPath) {
        try {
            fs.symlinkSync(target, linkPath, "file");
        } catch (e) {
            ctx.skip();
        }
        links.push(linkPath);
    }

    function makeZip(entries) {
        const zip = new Zip();
        entries.forEach((e) => zip.addFile(e.name, e.content === undefined ? null : Buffer.from(e.content)));
        return new Zip(zip.toBuffer());
    }

    const expectRejected = (promise, check) =>
        promise.then(
            () => {
                throw new Error("extraction through a symlink should have failed");
            },
            (err) => {
                expect(err).to.be.an("error");
                check();
            }
        );

    it("extractAllTo() refuses to write a file through a symlinked folder", function () {
        dirLink(this, outside, pth.join(root, "link"));
        const zip = makeZip([{ name: "link/evil.txt", content: "pwned" }]);

        expect(() => zip.extractAllTo(root, true)).to.throw(/file in the way/);
        expect(fs.existsSync(pth.join(outside, "evil.txt"))).to.be.false;
    });

    it("extractAllTo() refuses to create a folder through a symlinked folder", function () {
        dirLink(this, outside, pth.join(root, "link"));
        const zip = makeZip([{ name: "link/sub/" }]);

        expect(() => zip.extractAllTo(root, true)).to.throw(/file in the way/);
        expect(fs.existsSync(pth.join(outside, "sub"))).to.be.false;
    });

    it("extractAllTo() refuses to write through a symlink nested below a real folder", function () {
        fs.mkdirSync(pth.join(root, "a"));
        dirLink(this, outside, pth.join(root, "a", "link"));
        const zip = makeZip([{ name: "a/link/evil.txt", content: "pwned" }]);

        expect(() => zip.extractAllTo(root, true)).to.throw(/file in the way/);
        expect(fs.existsSync(pth.join(outside, "evil.txt"))).to.be.false;
    });

    it("extractAllTo() refuses to overwrite a file through a symlinked file", function () {
        const victim = pth.join(outside, "victim.txt");
        fs.writeFileSync(victim, "original");
        fileLink(this, victim, pth.join(root, "victim.txt"));
        const zip = makeZip([{ name: "victim.txt", content: "pwned" }]);

        expect(() => zip.extractAllTo(root, true)).to.throw(/file in the way/);
        expect(fs.readFileSync(victim, "utf8")).to.equal("original");
    });

    it("extractEntryTo() refuses to write a file through a symlinked folder", function () {
        dirLink(this, outside, pth.join(root, "link"));
        const zip = makeZip([{ name: "link/evil.txt", content: "pwned" }]);

        expect(() => zip.extractEntryTo("link/evil.txt", root, true, true)).to.throw(/file in the way/);
        expect(fs.existsSync(pth.join(outside, "evil.txt"))).to.be.false;
    });

    it("extractEntryTo() refuses to write folder children through a symlinked folder", function () {
        dirLink(this, outside, pth.join(root, "link"));
        const zip = makeZip([{ name: "link/" }, { name: "link/evil.txt", content: "pwned" }]);

        expect(() => zip.extractEntryTo("link/", root, true, true)).to.throw(/file in the way/);
        expect(fs.existsSync(pth.join(outside, "evil.txt"))).to.be.false;
    });

    it("extractAllToAsync() refuses to write a file through a symlinked folder", function () {
        dirLink(this, outside, pth.join(root, "link"));
        const zip = makeZip([{ name: "link/evil.txt", content: "pwned" }]);

        return expectRejected(zip.extractAllToAsync(root, true), () => {
            expect(fs.existsSync(pth.join(outside, "evil.txt"))).to.be.false;
        });
    });

    it("extractAllToAsync() refuses to create a folder through a symlinked folder", function () {
        dirLink(this, outside, pth.join(root, "link"));
        const zip = makeZip([{ name: "link/sub/" }]);

        return expectRejected(zip.extractAllToAsync(root, true), () => {
            expect(fs.existsSync(pth.join(outside, "sub"))).to.be.false;
        });
    });

    it("extractAllToAsync(callback) reports the error for a file below a nested symlinked folder", function (done) {
        fs.mkdirSync(pth.join(root, "a"));
        dirLink(this, outside, pth.join(root, "a", "link"));
        const zip = makeZip([{ name: "a/link/evil.txt", content: "pwned" }]);

        zip.extractAllToAsync(root, true, false, (err) => {
            try {
                expect(err).to.be.an("error");
                expect(err.message).to.match(/file in the way/);
                expect(fs.existsSync(pth.join(outside, "evil.txt"))).to.be.false;
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("extraction still works when the target folder itself is reached through a symlink", function () {
        const real = pth.join(base, "real");
        fs.mkdirSync(real);
        const rootLink = pth.join(base, "rootlink");
        dirLink(this, real, rootLink);
        const zip = makeZip([{ name: "sub/" }, { name: "sub/ok.txt", content: "ok" }]);

        zip.extractAllTo(rootLink, true);
        expect(fs.readFileSync(pth.join(real, "sub", "ok.txt"), "utf8")).to.equal("ok");

        // extracting again over the existing real folders is still allowed
        zip.extractEntryTo("sub/ok.txt", rootLink, true, true);
        expect(fs.readFileSync(pth.join(real, "sub", "ok.txt"), "utf8")).to.equal("ok");

        return zip.extractAllToAsync(rootLink, true).then(() => {
            expect(fs.readFileSync(pth.join(real, "sub", "ok.txt"), "utf8")).to.equal("ok");
        });
    });

    it("Utils.assertPathSafe() only rejects symlinks strictly below the root", function () {
        const linkPath = pth.join(root, "link");
        dirLink(this, outside, linkPath);
        const utils = new Utils();

        expect(() => utils.assertPathSafe(root, pth.join(linkPath, "x.txt"))).to.throw(/file in the way/);
        expect(() => utils.assertPathSafe(root, linkPath)).to.throw(/file in the way/);
        expect(() => utils.assertPathSafe(root, pth.join(root, "plain", "x.txt"))).to.not.throw();
        expect(() => utils.assertPathSafe(root, root)).to.not.throw();
        // the root itself may be a symlink: that is the caller's own choice
        expect(() => utils.assertPathSafe(linkPath, pth.join(linkPath, "x.txt"))).to.not.throw();
        // custom file systems without lstatSync cannot be checked and are left alone
        const noLstat = new Utils({ fs: { statSync: fs.statSync } });
        expect(() => noLstat.assertPathSafe(root, pth.join(linkPath, "x.txt"))).to.not.throw();
    });
});
