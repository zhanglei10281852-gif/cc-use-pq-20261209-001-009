import { canonical, check, integer } from '../contracts.js';
import { analyze } from './analyze.js';
import { sealReport } from './archive.js';

export async function explain(manifest, envelope, first, last = first) {
  const lower = integer(first, '首事件序号', 1, envelope.report.capture.events);
  const upper = integer(last, '末事件序号', lower, envelope.report.capture.events);
  check(upper - lower < 128, '一次最多查看 128 条证据');
  const events = [];
  const rederived = await analyze(manifest, (event, instance, attribution, detail) => {
    if (event.seq < lower || event.seq > upper) {
      return;
    }
    const record = {
      seq: event.seq,
      ns: event.ns.toString(16),
      instance: instance.key,
      process: instance.role,
      kind: event.kind,
    };
    if (event.kind === 'probe') {
      record.tid = event.tid;
      record.pc = event.pc.toString(16);
      record.attribution = attribution;
      record.phase = detail;
    }
    if (event.kind === 'loss') {
      record.scope = event.scope;
      record.lost = event.lost;
    }
    if (event.kind === 'map') {
      record.mapping = mappingView(event.map);
    }
    if (event.kind === 'map-reset') {
      record.mappings = event.maps.map(mappingView);
    }
    if (event.kind === 'unmap') {
      record.mapId = event.id;
    }
    if (event.kind === 'phase-enter') {
      record.phase = event.phase;
    }
    if (event.kind === 'phase-enter' || event.kind === 'phase-leave') {
      record.episode = event.episode;
      record.tid = event.tid;
    }
    events.push(record);
  });
  check(rederived.run === envelope.report.run, '采集演练编号与归档不一致');
  check(rederived.capture.sha256 === envelope.report.capture.sha256, '采集内容与归档不一致');
  check(rederived.policy.sha256 === envelope.report.policy.sha256, '规则与归档不一致');
  check(canonical(rederived.images) === canonical(envelope.report.images), '执行件目录与归档不一致');
  check(sealReport(rederived).digest === envelope.digest, '重查结论与归档不一致');
  return {
    run: rederived.run,
    reportDigest: envelope.digest,
    traceDigest: rederived.capture.sha256,
    events,
  };
}

function mappingView(map) {
  return {
    id: map.id,
    image: map.image,
    start: map.start.toString(16),
    end: map.end.toString(16),
    offset: map.offset.toString(16),
  };
}
