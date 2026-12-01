import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { copyFile, lstat, mkdir, readFile, rm, unlink } from "node:fs/promises";
import path from "node:path";
import dotenv from "dotenv";
import mysql from "mysql2/promise";
import sharp from "sharp";

dotenv.config({ quiet: true });
const [manifestPath, mode] = process.argv.slice(2);
if (!manifestPath || (mode && mode !== "--apply") || process.argv.length > 4) {
  console.error("Usage from the backend directory: node scripts/migrate-photo-files.mjs manifest.json [--apply]");
  process.exit(2);
}

const root = path.resolve("uploads");
const catalog = path.join(root, "catalog");
const privateDirectory = path.resolve(process.env.CUSTOMER_PHOTO_DIR || ".customer-photos");
const archive = path.resolve(process.env.PHOTO_LEGACY_ARCHIVE_DIR || ".legacy-photo-archive");
const apiOrigin = new URL(process.env.PUBLIC_API_ORIGIN || "https://api.thedesignhive.tech/").origin;
const filenamePattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,195}\.(?:jpe?g|png|webp|gif|avif)$/i;
const isInside = (parent, child) => {
  const relative = path.relative(parent, child);
  return relative === "" || (!path.isAbsolute(relative) && relative.split(path.sep)[0] !== "..");
};
if (isInside(root, privateDirectory) || isInside(privateDirectory, root) ||
    isInside(root, archive) || isInside(archive, root) ||
    isInside(privateDirectory, archive) || isInside(archive, privateDirectory)) {
  throw new Error("Public uploads, private photos and the archive require separate locations");
}

async function fileExists(file) {
  try {
    const info = await lstat(file);
    if (!info.isFile()) throw new Error("An input or output is not a regular file");
    return true;
  } catch (err) {
    if (err.code === "ENOENT") return false;
    throw err;
  }
}

async function requireRegularDirectory(dir) {
  const status = await lstat(dir);
  if (!status.isDirectory()) throw new Error("A storage directory is not a regular directory");
}

async function copyVerified(source, target) {
  if (!await fileExists(target)) {
    await copyFile(source, target, constants.COPYFILE_EXCL);
    return;
  }
  const [original, copy] = await Promise.all([readFile(source), readFile(target)]);
  if (!original.equals(copy)) throw new Error("An existing destination differs from its source");
}

async function importCustomer(db, item, source) {
  const bytes = await readFile(source);
  const metadata = await sharp(bytes, { limitInputPixels: 50_000_000 }).metadata();
  const kind = metadata.format === "heif" && metadata.compression === "av1" ? "avif" : metadata.format;
  const extension = { jpeg: "jpg", png: "png", webp: "webp", gif: "gif", avif: "avif" }[kind];
  if (!extension || !metadata.width || !metadata.height || metadata.width * metadata.height > 50_000_000) {
    throw new Error("A customer photo needs manual format review");
  }
  const files = [];
  let saving = false;
  const connection = await db.getConnection();
  try {
    await connection.beginTransaction();
    const byOrder = new Map();
    for (const { id, field } of item.orderItems) {
      const [[row]] = await connection.query(
        "SELECT order_id, customization FROM order_items WHERE id = ? FOR UPDATE", [id]
      );
      if (!row) throw new Error("A reviewed order item was not found");
      const customization = typeof row.customization === "string" ? JSON.parse(row.customization) : row.customization;
      if (typeof customization?.[field] !== "string") throw new Error("The reviewed order item lacks the selected photo field");
      const priorUrl = new URL(customization[field], apiOrigin);
      if (priorUrl.origin === apiOrigin && /^\/api\/customer-photos\/[a-f0-9-]{36}\.(?:jpg|png|webp|gif|avif)$/.test(priorUrl.pathname)) {
        const filename = path.posix.basename(priorUrl.pathname);
        const [[linked]] = await connection.query(
          "SELECT filename FROM customer_photos WHERE filename = ? AND order_id = ?", [filename, row.order_id]
        );
        if (!linked || !await fileExists(path.join(privateDirectory, filename))) throw new Error("An existing private mapping needs review");
        byOrder.set(row.order_id, filename);
        continue;
      }
      if (priorUrl.pathname !== "/uploads/" + item.file) throw new Error("The reviewed order item no longer references this source file");
      let filename = byOrder.get(row.order_id);
      if (!filename) {
        filename = randomUUID() + "." + extension;
        const dest = path.join(privateDirectory, filename);
        await copyFile(source, dest, constants.COPYFILE_EXCL);
        files.push(dest);
        await connection.query("INSERT INTO customer_photos (filename, order_id) VALUES (?, ?)", [filename, row.order_id]);
        byOrder.set(row.order_id, filename);
      }
      customization[field] = apiOrigin + "/api/customer-photos/" + filename;
      await connection.query("UPDATE order_items SET customization = ? WHERE id = ?", [JSON.stringify(customization), id]);
    }
    saving = true;
    await connection.commit();
  } catch (err) {
    await connection.rollback().catch(() => {});
    // A connection failure while receiving commit acknowledgement can leave the result uncertain.
    if (!saving) await Promise.all(files.map((file) => rm(file, { force: true })));
    throw err;
  } finally {
    connection.release();
  }
}

async function run() {
  const { catalogFiles = [], customerFiles = [], quarantineFiles = [] } = JSON.parse(await readFile(manifestPath, "utf8"));
  if (![catalogFiles, customerFiles, quarantineFiles].every(Array.isArray)) throw new Error("Invalid manifest lists");
  const names = [...catalogFiles, ...customerFiles.map(({ file }) => file), ...quarantineFiles];
  if (names.some((file) => typeof file !== "string" || !filenamePattern.test(file)) ||
      new Set(names.map((file) => file.toLowerCase())).size !== names.length ||
      customerFiles.some(({ orderItems }) => !Array.isArray(orderItems) || !orderItems.length ||
        orderItems.some(({ id, field }) => typeof id !== "string" || !id || !["imageUrl", "designUrl"].includes(field)))) {
    throw new Error("The manifest includes an invalid or conflicting file or order mapping");
  }
  await requireRegularDirectory(root);
  for (const file of names) {
    if (!await fileExists(path.join(root, file)) &&
        !(catalogFiles.includes(file) ? await fileExists(path.join(catalog, file)) : await fileExists(path.join(archive, file)))) {
      throw new Error("A manifest file requires manual recovery");
    }
  }
  if (mode !== "--apply") {
    console.log(JSON.stringify({ mode: "dry-run", catalog: catalogFiles.length, customer: customerFiles.length, quarantine: quarantineFiles.length }));
    return;
  }

  for (const dir of [catalog, privateDirectory, archive]) {
    await mkdir(dir, { recursive: true, mode: 0o700 });
    await requireRegularDirectory(dir);
  }
  for (const file of catalogFiles) {
    const source = path.join(root, file);
    if (await fileExists(source)) await copyVerified(source, path.join(catalog, file));
  }
  const db = mysql.createPool({ host: process.env.DB_HOST, user: process.env.DB_USER, password: process.env.DB_PASSWORD, database: process.env.DB_NAME });
  try {
    for (const photo of customerFiles) {
      const file = path.join(root, photo.file);
      const backup = path.join(archive, photo.file);
      await importCustomer(db, photo, await fileExists(file) ? file : backup);
    }
    for (const filename of [...customerFiles.map(({ file }) => file), ...quarantineFiles]) {
      const source = path.join(root, filename);
      if (!await fileExists(source)) continue;
      await copyVerified(source, path.join(archive, filename));
      await unlink(source);
    }
  } finally {
    await db.end();
  }
  console.log(JSON.stringify({ mode: "apply", catalog: catalogFiles.length, customer: customerFiles.length, quarantine: quarantineFiles.length }));
}

run().catch(() => {
  console.error("Photo migration stopped. Keep the legacy archive private and reconcile the reviewed manifest before retrying.");
  process.exitCode = 1;
});
