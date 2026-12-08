import { check, InputError } from '../contracts.js';
import { mergeVerdicts } from './policy.js';

const EVENTS_PER_EPISODE = 20;
const KNOWN = new Set(['forbidden', 'required', 'context']);

class PhaseEvidence {
  constructor(contract, instance, event) {
    this.contract = contract;
    this.identity = {
      process: instance.role,
      instance: instance.key,
      tid: event.tid,
      phase: event.phase,
      episode: event.episode,
    };
    this.firstSeq = event.seq;
    this.finalSeq = null;
    this.gaps = new Set();
    this.counts = new Map();
    this.support = new Map();
  }

  mark(event, attribution, finding) {
    this.counts.set(finding, (this.counts.get(finding) ?? 0) + 1);
    if (!KNOWN.has(finding)) {
      this.gaps.add(finding);
    }
    if (!this.support.has(finding)) {
      this.support.set(finding, []);
    }
    const records = this.support.get(finding);
    if (records.length < EVENTS_PER_EPISODE) {
      records.push({
        seq: event.seq,
        pc: event.pc.toString(16),
        ...attribution,
      });
    }
  }

  close(reason, seq) {
    this.finalSeq = seq;
    if (reason) {
      this.gaps.add(reason);
    }
  }

  finish() {
    const required = this.counts.get('required') ?? 0;
    const forbidden = this.counts.get('forbidden') ?? 0;
    let verdict = 'pass';
    const reasons = [...this.gaps];
    if (forbidden > 0) {
      verdict = 'violation';
      reasons.push('forbidden-path-observed');
    } else if (this.gaps.size > 0) {
      verdict = 'incomplete';
    } else if (required < this.contract.minimum) {
      verdict = 'violation';
      reasons.push('required-path-shortfall');
    }
    return {
      ...this.identity,
      firstSeq: this.firstSeq,
      finalSeq: this.finalSeq,
      verdict,
      reasons: reasons.sort(),
      counts: Object.fromEntries(this.counts),
      evidence: Object.fromEntries(this.support),
    };
  }
}

export class Coverage {
  #policy;
  #stages = new Map();
  #open = new Map();
  #witnesses = new Map();
  #used = new Map();
  #unscoped = 0;
  #loss = 0;

  constructor(policy) {
    this.#policy = policy;
    for (const stage of policy.stages()) {
      this.#stages.set(stage, []);
      this.#witnesses.set(stage, new Map());
    }
  }

  observe(event, instance, attribution) {
    try {
      return this.transition(event, instance, attribution);
    } catch (cause) {
      if (!(cause instanceof InputError)) {
        throw cause;
      }
      throw new InputError('阶段记录序号 ' + event.seq + '：' + cause.message, { cause });
    }
  }

  transition(event, instance, attribution) {
    switch (event.kind) {
      case 'process-open':
        this.#open.set(instance.key, new Map());
        this.#used.set(instance.key, new Set());
        break;
      case 'phase-enter':
        this.enter(event, instance);
        break;
      case 'phase-leave':
        this.leave(event, instance);
        break;
      case 'probe':
        return this.record(event, instance, attribution);
      case 'loss':
        this.#loss += event.lost;
        for (const current of this.#open.get(instance.key).values()) {
          current.evidence?.gaps.add('loss-' + event.scope);
        }
        break;
      case 'process-close':
        this.closeInstance(instance, 'process-ended-with-open-phase', event.seq);
        break;
    }
  }

  enter(event, instance) {
    const open = this.#open.get(instance.key);
    const used = this.#used.get(instance.key);
    check(!open.has(event.tid), '同一线程已有进行中的阶段');
    check(!used.has(event.episode), '同一进程实例中阶段编号重复');
    used.add(event.episode);
    const rule = this.#policy.match(instance.role, event.phase);
    const evidence = rule ? new PhaseEvidence(rule, instance, event) : null;
    open.set(event.tid, { episode: event.episode, evidence });
    if (evidence) {
      this.#stages.get(rule).push(evidence);
    }
  }

  leave(event, instance) {
    const open = this.#open.get(instance.key);
    const current = open.get(event.tid);
    check(current?.episode === event.episode, '找不到正在结束的阶段');
    current.evidence?.close(null, event.seq);
    open.delete(event.tid);
  }

  record(event, instance, attribution) {
    const evidence = this.#open.get(instance.key).get(event.tid)?.evidence;
    if (!evidence) {
      this.#unscoped += 1;
      return null;
    }
    const category = this.#policy.classify(evidence.contract, attribution);
    evidence.mark(event, attribution, category);
    const witnesses = this.#witnesses.get(evidence.contract);
    for (const symbol of attribution.symbols ?? []) {
      const { role } = attribution;
      const key = JSON.stringify([role, symbol, category]);
      if (!witnesses.has(key)) {
        witnesses.set(key, { role, symbol, category });
      }
    }
    return { ...evidence.identity, category };
  }

  closeInstance(instance, reason, seq) {
    const open = this.#open.get(instance.key);
    for (const current of open.values()) {
      current.evidence?.close(reason, seq);
    }
    this.#open.delete(instance.key);
    this.#used.delete(instance.key);
  }

  report(openInstances) {
    for (const instance of openInstances) {
      this.closeInstance(instance, 'capture-ended-with-open-phase', null);
    }
    const stages = [];
    for (const [contract, evidence] of this.#stages) {
      const episodes = evidence.map(item => item.finish());
      const observed = episodes.filter(item => item.finalSeq !== null && !item.reasons.includes('process-ended-with-open-phase')).length;
      const minimum = observed >= contract.episodes ? 'pass' : 'incomplete';
      stages.push({
        process: contract.process,
        phase: contract.phase,
        minimumEpisodes: contract.episodes,
        observedEpisodes: observed,
        verdict: mergeVerdicts([minimum, ...episodes.map(item => item.verdict)]),
        episodes,
        witnesses: Array.from(this.#witnesses.get(contract).values()),
      });
    }
    return {
      verdict: mergeVerdicts(stages.map(stage => stage.verdict)),
      outsidePolicyProbes: this.#unscoped,
      lostRecords: this.#loss,
      stages,
    };
  }
}
