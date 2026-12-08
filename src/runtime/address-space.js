import { check, InputError } from '../contracts.js';

const LIVE_PROCESSES = 1024;
const LIVE_MAPPINGS = 4096;

function lowerBound(mappings, start) {
  let first = 0;
  let last = mappings.length;
  while (first < last) {
    const middle = Math.floor((first + last) / 2);
    if (mappings[middle].start < start) {
      first = middle + 1;
    } else {
      last = middle;
    }
  }
  return first;
}

class Mappings {
  #byId = new Map();
  #ordered = [];
  #certain = true;

  insert(entry) {
    const index = lowerBound(this.#ordered, entry.start);
    check(!this.#byId.has(entry.id), '同一进程中的映射编号重复');
    check(this.#ordered.length < LIVE_MAPPINGS, '执行映射数量超限');
    check(index === 0 || this.#ordered[index - 1].end <= entry.start, '执行映射范围冲突');
    check(index === this.#ordered.length || entry.end <= this.#ordered[index].start, '执行映射范围冲突');
    this.#byId.set(entry.id, entry);
    this.#ordered.splice(index, 0, entry);
  }

  remove(id) {
    const entry = this.#byId.get(id);
    check(entry, '卸载了未观察到的映射：' + id);
    this.#byId.delete(id);
    this.#ordered.splice(lowerBound(this.#ordered, entry.start), 1);
  }

  lose() {
    this.#certain = false;
    this.#byId.clear();
    this.#ordered.length = 0;
  }

  apply(event) {
    if (event.kind === 'map-reset') {
      const snapshot = new Mappings();
      for (const entry of event.maps) {
        snapshot.insert(entry);
      }
      this.#byId = snapshot.#byId;
      this.#ordered = snapshot.#ordered;
      this.#certain = true;
    } else if (this.#certain) {
      if (event.kind === 'map') {
        this.insert(event.map);
      } else {
        this.remove(event.id);
      }
    }
  }

  locate(pc) {
    if (!this.#certain) {
      return { status: 'mapping-loss' };
    }
    const index = lowerBound(this.#ordered, pc);
    const mapping = this.#ordered[index]?.start === pc ? this.#ordered[index] : this.#ordered[index - 1];
    if (!mapping || pc >= mapping.end) {
      return { status: 'unmapped' };
    }
    if (mapping.image === null) {
      return { status: 'anonymous', mapId: mapping.id };
    }
    return {
      status: 'mapped',
      mapId: mapping.id,
      image: mapping.image,
      fileOffset: mapping.offset + pc - mapping.start,
    };
  }
}

export class ProcessEpisodes {
  #byPid = new Map();
  #lifetime = new Map();

  process(event) {
    const instance = this.#byPid.get(event.pid);
    check(instance, '事件需要已打开的进程：' + event.pid);
    return instance;
  }

  observe(event) {
    try {
      return this.transition(event);
    } catch (cause) {
      if (!(cause instanceof InputError)) {
        throw cause;
      }
      throw new InputError('执行记录序号 ' + event.seq + '：' + cause.message, { cause });
    }
  }

  transition(event) {
    if (event.kind === 'process-open') {
      check(!this.#byPid.has(event.pid), '进程号已在使用：' + event.pid);
      check(this.#byPid.size < LIVE_PROCESSES, '活跃进程超限');
      const epoch = (this.#lifetime.get(event.pid) ?? 0) + 1;
      this.#lifetime.set(event.pid, epoch);
      const instance = {
        key: event.pid + '.' + epoch,
        role: event.process,
        mappings: new Mappings(),
      };
      this.#byPid.set(event.pid, instance);
      return { instance };
    }

    const instance = this.process(event);
    switch (event.kind) {
      case 'process-close':
        this.#byPid.delete(event.pid);
        break;
      case 'map':
      case 'unmap':
      case 'map-reset':
        instance.mappings.apply(event);
        break;
      case 'loss':
        if (event.scope !== 'probes') {
          instance.mappings.lose();
        }
        break;
      case 'probe':
        return { instance, attribution: instance.mappings.locate(event.pc) };
    }
    return { instance };
  }

  openInstances() {
    return Array.from(this.#byPid.values());
  }
}
