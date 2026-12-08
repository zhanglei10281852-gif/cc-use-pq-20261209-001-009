import { buildId, check, digest, enclosedFile, fields, identifier, list, readBounded, sha256, unique } from '../contracts.js';
import { verifiedImage } from './elf-image.js';

const MAX_IMAGE = 32 * 1024 * 1024;
const MAX_CATALOG = 96 * 1024 * 1024;

function entry(row) {
  fields(row, ['identity', 'role', 'path', 'sha256']);
  buildId(row.identity);
  identifier(row.role, '执行件角色');
  digest(row.sha256);
  check(typeof row.path === 'string', '执行件路径无效');
  return row;
}

export class ArtifactCatalog {
  #records;
  #images = new Map();

  static async from(entries, root) {
    const catalog = new ArtifactCatalog(entries);
    let size = 0;
    for (const record of catalog.#records.values()) {
      const bytes = await readBounded(await enclosedFile(root, record.path), Math.min(MAX_IMAGE, MAX_CATALOG - size));
      size += bytes.length;
      check(sha256(bytes) === record.sha256, '执行件摘要不匹配：' + record.identity);
      const image = verifiedImage(bytes, record.identity);
      catalog.#images.set(record.identity, image);
    }
    return catalog;
  }

  constructor(entries) {
    const records = list(entries, '执行件', entry, 64);
    this.#records = unique(records, item => item.identity, 'build ID');
  }

  observe(mapping) {
    if (mapping.status !== 'mapped') {
      return mapping;
    }
    const { mapId, image, fileOffset } = mapping;
    const source = { mapId, image, fileOffset: fileOffset.toString(16) };
    const record = this.#records.get(image);
    if (!record) {
      return { ...source, status: 'image-unavailable' };
    }
    return {
      ...source,
      role: record.role,
      ...this.#images.get(image).attribute(fileOffset),
    };
  }

  identities() {
    return Array.from(this.#records.values(), ({ identity, role, sha256: hash }) => ({
      identity, role, sha256: hash,
    })).sort((a, b) => a.identity.localeCompare(b.identity, 'en'));
  }
}
