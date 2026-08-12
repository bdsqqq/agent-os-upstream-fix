import { createRequire } from "node:module";
import { chmod, mkdtemp, readFile, realpath, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import vm from "node:vm";
import { describe, expect, test } from "vitest";

const require = createRequire(import.meta.url);
const piRoot = await realpath(
	join(import.meta.dirname, "../node_modules/@mariozechner/pi-coding-agent"),
);

describe("Pi 0.60.0 security patches", () => {
	test("creates auth.json with mode 0600", async () => {
		const { FileAuthStorageBackend } = await import(
			pathToFileURL(join(piRoot, "dist/core/auth-storage.js")).href
		);
		const root = await mkdtemp(join(tmpdir(), "pi-auth-mode-"));
		const authPath = join(root, "auth.json");
		const previousUmask = process.umask(0);

		try {
			const backend = new FileAuthStorageBackend(authPath);
			backend.withLock(() => ({ result: undefined, next: '{"token":"secret"}' }));
		} finally {
			process.umask(previousUmask);
		}

		expect((await stat(authPath)).mode & 0o777).toBe(0o600);
	});

	test("contains git paths under a mode-0700 extension cache", async () => {
		const managerModule = await import(
			pathToFileURL(join(piRoot, "dist/core/package-manager.js")).href
		);
		const git = await import(pathToFileURL(join(piRoot, "dist/utils/git.js")).href);
		const agentDir = await mkdtemp(join(tmpdir(), "pi-agent-dir-"));
		const extensionRoot = managerModule.getExtensionTempFolder(agentDir);

		expect((await stat(extensionRoot)).mode & 0o777).toBe(0o700);
		await chmod(extensionRoot, 0o755);
		expect(managerModule.getExtensionTempFolder(agentDir)).toBe(extensionRoot);
		expect((await stat(extensionRoot)).mode & 0o777).toBe(0o700);

		const manager = new managerModule.DefaultPackageManager({
			cwd: agentDir,
			agentDir,
			settingsManager: {},
		});
		expect(() => manager.resolveManagedPath(extensionRoot, "..", "escape")).toThrow(
			/outside package install root/,
		);
		expect(git.parseGitUrl("git:https://github.com/example/%2e%2e/escape.git")).toBeNull();
	});

	test("strips C0 controls before applying the exported-HTML URL allowlist", async () => {
		const template = await readFile(join(piRoot, "dist/core/export-html/template.js"), "utf8");
		const sanitizerSource = template.match(
			/function sanitizeMarkdownUrl\(value\) \{[\s\S]*?\n      \}/,
		)?.[0];
		expect(sanitizerSource).toBeDefined();

		const context: { sanitize?: (value: string) => string | null } = {};
		vm.runInNewContext(`${sanitizerSource}; sanitize = sanitizeMarkdownUrl`, context);

		expect(context.sanitize?.("java\0script:alert(1)")).toBeNull();
		expect(context.sanitize?.("data:text/html,evil")).toBeNull();
		expect(context.sanitize?.("https://example.com/path")).toBe("https://example.com/path");
		expect(template).toContain("sanitizeMarkdownUrl(token.href)");
	});

	test("rejects every ZIP symlink before reading or creating it", async () => {
		const extractZipPath = require.resolve("extract-zip", { paths: [piRoot] });
		const extractZip = require(extractZipPath) as (
			zipPath: string,
			options: { dir: string },
		) => Promise<void>;
		const root = await mkdtemp(join(tmpdir(), "pi-zip-symlink-"));
		const zipPath = join(root, "symlink.zip");
		const output = join(root, "output");
		const symlinkZip = Buffer.from(
			"UEsDBBQAAAAAAAAAIQBJuqQACgAAAAoAAAAEAAAAbGlua3RhcmdldC50eHRQSwECFAMUAAAAAAAAACEASbqkAAoAAAAKAAAABAAAAAAAAAAAAAAA/6EAAAAAbGlua1BLBQYAAAAAAQABADIAAAAsAAAAAAA=",
			"base64",
		);
		await writeFile(zipPath, symlinkZip);

		await expect(extractZip(zipPath, { dir: output })).rejects.toThrow(
			/Symlink entry rejected/,
		);
	});
});
