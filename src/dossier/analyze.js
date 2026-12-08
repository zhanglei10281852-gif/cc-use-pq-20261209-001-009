import { dirname, resolve } from 'node:path';
import { check, enclosedFile, fields, parseJson, readBounded } from '../contracts.js';
import { readTrace, TRACE_LIMIT } from '../capture/stream.js';
import { ProcessEpisodes } from '../runtime/address-space.js';
import { ArtifactCatalog } from '../runtime/catalog.js';
import { AuditPolicy } from '../audit/policy.js';
import { Coverage } from '../audit/coverage.js';

export async function analyze(manifestPath, observe) {
  const path = resolve(manifestPath);
  const raw = await readBounded(path, 512 * 1024);
  const manifest = parseJson(raw.toString('utf8'), '演练清单');
  fields(manifest, ['schema', 'trace', 'artifacts', 'policy']);
  check(manifest.schema === 1, '不支持的演练清单版本');
  const root = dirname(path);
  const policy = new AuditPolicy(manifest.policy);
  const trace = readTrace(await readBounded(await enclosedFile(root, manifest.trace), TRACE_LIMIT));
  const images = await ArtifactCatalog.from(manifest.artifacts, root);
  const processes = new ProcessEpisodes();
  const coverage = new Coverage(policy);

  for (const event of trace.events) {
    const { instance, attribution } = processes.observe(event);
    const resolved = attribution ? images.observe(attribution) : undefined;
    const detail = coverage.observe(event, instance, resolved);
    observe?.(event, instance, resolved, detail);
  }
  return {
    schema: 1,
    run: trace.header.run,
    capture: {
      machine: trace.header.machine,
      clock: trace.header.clock,
      events: trace.events.length,
      sha256: trace.traceDigest,
    },
    images: images.identities(),
    policy: policy.identity(),
    ...coverage.report(processes.openInstances()),
  };
}
