import { HttpClient, HttpParams } from '@angular/common/http';
import { Component, DestroyRef, ViewEncapsulation, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { ClarityModule } from '@clr/angular';
import { Subscription, forkJoin, switchMap, timer } from 'rxjs';
import { errorText } from '../auth';
import { AgoPipe, refreshTicks } from '../ui';

type Tone = 'ok' | 'warn' | 'info' | 'bad' | 'neutral';

/** One playbook of GET /api/config/playbooks. `targets` are the hosts its `hosts:` pattern selects. */
export interface PlaybookRow {
  name: string;
  description: string;
  pattern: string;
  targets: string[];
  last_check: { id: string; status: string; finished: number | null; started: number; limit: string[] } | null;
}

/** One inventory host of GET /api/config/playbooks, with what a run needs for it. */
export interface HostRow {
  id: string;
  name: string;
  groups: string[];
  pinned: boolean;
  credential: boolean;
}

export interface PlaybooksState {
  runner: boolean;
  apply: boolean;
  error: string | null;
  playbooks: PlaybookRow[];
  hosts: HostRow[];
}

export interface HostStat {
  ok: number;
  changed: number;
  failed: number;
  unreachable: number;
  skipped: number;
}

/** GET /api/config/runs/<id>: the run with the runner's result (or its status while it runs). */
export interface RunView {
  id: string;
  playbook: string;
  mode: 'check' | 'apply';
  limit: string[];
  user: string;
  started: number;
  finished: number | null;
  trigger: string;
  check_of: string | null;
  recheck_of: string | null;
  refused: string | null;
  status: string;
  rc: number | null;
  hosts: Record<string, HostStat>;
  totals: { hosts?: number; changed?: number; failed?: number; unreachable?: number };
  changes: { host: string; task: string }[];
  failures: { host: string; task: string; kind: string; msg: string }[];
  error: string | null;
  apply_hosts?: string[];
  apply_until?: number;
}

export interface RunSummary {
  id: string;
  playbook: string;
  mode: 'check' | 'apply';
  limit: string[];
  user: string;
  started: number;
  finished: number | null;
  status: string;
  totals: RunView['totals'];
  trigger: string;
  check_of: string | null;
  recheck_of: string | null;
  refused: string | null;
}

const UNFINISHED = ['queued', 'running', 'unknown'];
const STATUS: Record<string, { tone: Tone; text: string }> = {
  'in sync': { tone: 'ok', text: 'in sync' },
  differs: { tone: 'warn', text: 'differs' },
  applied: { tone: 'ok', text: 'applied' },
  failed: { tone: 'bad', text: 'failed' },
  unreachable: { tone: 'bad', text: 'unreachable' },
  timeout: { tone: 'bad', text: 'timed out' },
  interrupted: { tone: 'bad', text: 'interrupted' },
  refused: { tone: 'bad', text: 'refused' },
  'no hosts': { tone: 'neutral', text: 'no hosts' },
  queued: { tone: 'info', text: 'queued' },
  running: { tone: 'info', text: 'running' },
  unknown: { tone: 'neutral', text: 'unknown' },
};

/** Status of a run as a dot and a word (never colour alone). */
function statusOf(status: string | null | undefined): { tone: Tone; text: string } {
  return STATUS[status ?? 'unknown'] ?? STATUS['unknown'];
}

/** Log lines: diff additions and removals, task headings, and the result words Ansible prints. */
function lineTone(line: string): string {
  if (/^(PLAY|TASK|RUNNING HANDLER) \[/.test(line)) return 'head';
  if (line.startsWith('@@')) return 'hunk';
  if (line.startsWith('+') && !line.startsWith('+++')) return 'add';
  if (line.startsWith('-') && !line.startsWith('---')) return 'del';
  if (/^(fatal|failed|unreachable)\b/.test(line) || line.startsWith('[runner]')) return 'bad';
  if (/^changed\b/.test(line)) return 'changed';
  if (/^ok\b/.test(line)) return 'ok';
  if (/^(skipping|skipped)\b/.test(line)) return 'muted';
  return '';
}

/**
 * Configuration management: Ansible checks of the devices in the inventory, and the confirmed apply that follows a
 * check. Its own HTTP calls, like the discovery page. Styles are unscoped and prefixed with .config-mgmt so the
 * body[cds-theme="dark"] rules match.
 */
@Component({
  selector: 'app-config-mgmt',
  imports: [ClarityModule, FormsModule, AgoPipe],
  encapsulation: ViewEncapsulation.None,
  template: `
    <div class="config-mgmt">
      <div class="page-head">
        <h2>Configuration</h2>
        @if (data(); as d) {
          <span class="status" [class]="'status tone-' + (d.runner ? 'ok' : 'warn')">
            <span class="dot" aria-hidden="true"></span>{{ d.runner ? 'runner up' : 'runner down' }}
          </span>
        }
      </div>
      <p class="muted">Ansible checks for the hosts in the inventory. A check changes nothing. An apply is a separate step:
        it runs only on hosts that the last check reached and found changes on, and only after you type the playbook name.</p>

      @if (message(); as m) {
        <clr-alert [clrAlertType]="m.type" [clrAlertClosable]="true" (clrAlertClosedChange)="message.set(null)">
          <clr-alert-item><span class="alert-text">{{ m.text }}</span></clr-alert-item>
        </clr-alert>
      }

      @if (data(); as d) {
        @if (!d.runner) {
          <clr-alert clrAlertType="warning" [clrAlertClosable]="false">
            <clr-alert-item><span class="alert-text">{{ d.error || 'The Ansible runner is not running.' }}
              Start it with <span class="mono">docker compose --profile ansible up -d</span>.</span></clr-alert-item>
          </clr-alert>
        }

        <section class="block" aria-labelledby="cfg-playbooks">
          <h3 id="cfg-playbooks">Playbooks</h3>
          @for (b of d.playbooks; track b.name) {
            <div class="row">
              <div class="row-main">
                <div class="mono">{{ b.name }}</div>
                <div class="muted sm">{{ b.description }}</div>
                <div class="muted sm">{{ b.targets.length }} host{{ b.targets.length === 1 ? '' : 's' }}
                  @if (b.last_check; as lc) {
                    · last check
                    <span class="status" [class]="'status tone-' + statusOf(lc.status).tone"><span class="dot" aria-hidden="true"></span>{{ statusOf(lc.status).text }}</span>
                    {{ lc.finished ?? lc.started | ago }}
                  } @else { · never checked }
                </div>
              </div>
              <button type="button" class="btn btn-sm btn-outline" [disabled]="!d.runner || b.targets.length === 0"
                      (click)="setup(b.name)">Check…</button>
            </div>
            @if (selected() === b.name) {
              <div class="setup">
                <p class="muted sm">Hosts to check (all by default):</p>
                <div class="host-picks">
                  @for (h of b.targets; track h) {
                    <clr-checkbox-wrapper>
                      <input type="checkbox" clrCheckbox [name]="'pick-' + h" [ngModel]="picked().includes(h)"
                             (ngModelChange)="toggle(h, $event)" />
                      <label>{{ hostName(d, h) }}</label>
                    </clr-checkbox-wrapper>
                  }
                </div>
                <div class="btns">
                  <button type="button" class="btn btn-sm btn-primary" [disabled]="busy() || picked().length === 0"
                          (click)="startCheck(b)">{{ busy() ? 'Starting…' : 'Check ' + picked().length + ' host' + (picked().length === 1 ? '' : 's') }}</button>
                  <button type="button" class="btn btn-sm btn-link" (click)="selected.set(null)">Cancel</button>
                </div>
              </div>
            }
          } @empty {
            <p class="muted">No playbooks found in ansible/playbooks.</p>
          }
        </section>

        <section class="block" aria-labelledby="cfg-hosts">
          <h3 id="cfg-hosts">Hosts</h3>
          <p class="muted sm">A host runs only with a pinned SSH host key and a key in the vault. Pin keys on the Shell page.</p>
          @if (d.hosts.length) {
            <div class="hosts">
              @for (h of d.hosts; track h.id) {
                <div class="host">
                  <span class="mono">{{ h.name }}</span>
                  <span class="muted sm">{{ h.groups.join(', ') }}</span>
                  <span class="status" [class]="'status tone-' + (h.pinned ? 'ok' : 'bad')"><span class="dot" aria-hidden="true"></span>{{ h.pinned ? 'host key pinned' : 'no pinned host key' }}</span>
                  <span class="status" [class]="'status tone-' + (h.credential ? 'ok' : 'bad')"><span class="dot" aria-hidden="true"></span>{{ h.credential ? 'key in vault' : 'no key in vault' }}</span>
                </div>
              }
            </div>
          } @else {
            <p class="muted">No devices have an <span class="mono">ansible:</span> key in config/devices.yml.</p>
          }
        </section>
      } @else if (loading()) {
        <p class="muted">Loading configuration…</p>
      }

      @if (run(); as r) {
        <section class="block" aria-labelledby="cfg-run">
          <div class="run-head">
            <h3 id="cfg-run">{{ r.mode === 'check' ? 'Check' : 'Apply' }} · <span class="mono">{{ r.playbook }}</span></h3>
            <span class="status" [class]="'status tone-' + statusOf(r.status).tone"><span class="dot" aria-hidden="true"></span>{{ statusOf(r.status).text }}</span>
          </div>
          <p class="muted sm">Started {{ r.started | ago }} by {{ r.user }}{{ r.trigger === 'recheck' ? ' · re-check after an apply' : '' }}
            · {{ r.limit.length }} host{{ r.limit.length === 1 ? '' : 's' }}</p>
          @if (r.refused) { <p class="bad-text">Refused: {{ r.refused }}</p> }
          @if (r.error) { <p class="muted sm">{{ r.error }}</p> }

          @if (hostRows(r).length) {
            <div class="chips">
              @for (h of hostRows(r); track h.host) {
                <span class="chip" [title]="h.host">
                  <span class="dot" [class]="'dot tone-' + h.tone" aria-hidden="true"></span>
                  <span class="mono">{{ h.host }}</span> {{ h.text }}
                </span>
              }
            </div>
          }

          @if (r.failures.length) {
            <p class="block-label">Failures</p>
            <ul class="plain">
              @for (f of r.failures; track $index) {
                <li><span class="mono">{{ f.host }}</span> · {{ f.task }} · {{ f.kind === 'unreachable' ? 'unreachable' : 'failed' }}@if (f.msg) { <span class="muted"> · {{ f.msg }}</span> }</li>
              }
            </ul>
          }
          @if (r.changes.length) {
            <p class="block-label">{{ r.mode === 'check' ? 'Would change' : 'Changed' }}</p>
            <ul class="plain">
              @for (c of r.changes; track $index) { <li><span class="mono">{{ c.host }}</span> · {{ c.task }}</li> }
            </ul>
          }

          @if (r.mode === 'check' && (r.apply_hosts?.length ?? 0) > 0) {
            <div class="apply-box">
              <div>
                <strong>Apply to {{ r.apply_hosts!.length }} host{{ r.apply_hosts!.length === 1 ? '' : 's' }}</strong>
                <span class="muted sm"> {{ r.apply_hosts!.join(', ') }}</span>
              </div>
              @if (!data()?.apply) {
                <p class="muted sm">Apply is off on this box (ANSIBLE_APPLY=false).</p>
              } @else if (windowLeft() > 0) {
                <p class="muted sm">This check is valid for {{ clock(windowLeft()) }} more.</p>
              } @else {
                <p class="muted sm">This check is older than 15 minutes. Check again to apply.</p>
              }
              <button type="button" class="btn btn-sm btn-primary" [disabled]="!canApply()" (click)="openApply()">
                Apply to {{ r.apply_hosts!.length }} host{{ r.apply_hosts!.length === 1 ? '' : 's' }}
              </button>
            </div>
          }

          <p class="block-label">Log</p>
          @if (logLines().length) {
            <pre class="log" aria-label="Run log">@for (l of logLines(); track $index) {<span class="ln" [class]="l.tone">{{ l.text }}
</span>}</pre>
          } @else {
            <p class="muted sm">{{ UNFINISHED.includes(r.status) ? 'Waiting for output…' : 'No output.' }}</p>
          }
        </section>
      }

      @if (runs().length) {
        <section class="block" aria-labelledby="cfg-history">
          <h3 id="cfg-history">Runs</h3>
          <div class="history">
            @for (x of runs(); track x.id) {
              <button type="button" class="history-row" (click)="open(x.id)" [attr.aria-label]="'Open run ' + x.playbook">
                <span class="mono">{{ x.playbook }}</span>
                <span class="muted sm">{{ x.mode }} · {{ x.limit.length }} host{{ x.limit.length === 1 ? '' : 's' }}{{ x.trigger === 'recheck' ? ' · re-check' : '' }}</span>
                <span class="status" [class]="'status tone-' + statusOf(x.status).tone"><span class="dot" aria-hidden="true"></span>{{ statusOf(x.status).text }}</span>
                <span class="muted sm">{{ x.started | ago }} by {{ x.user }}</span>
              </button>
            }
          </div>
        </section>
      }

      <clr-modal [clrModalOpen]="applyOpen()" (clrModalOpenChange)="applyOpen.set($event)" clrModalSize="md">
        <h3 class="modal-title">Apply {{ run()?.playbook }}</h3>
        <div class="modal-body">
          <p>This changes {{ run()?.apply_hosts?.length ?? 0 }} host{{ (run()?.apply_hosts?.length ?? 0) === 1 ? '' : 's' }} for real:
            <span class="mono">{{ run()?.apply_hosts?.join(', ') }}</span>. Hosts that the check did not reach, or that had
            a failed task, are left out.</p>
          <form class="clr-form">
            <clr-input-container>
              <label>Type the playbook name to confirm</label>
              <input clrInput name="confirm" [ngModel]="confirmText()" (ngModelChange)="confirmText.set($event)"
                     autocomplete="off" [placeholder]="run()?.playbook ?? ''" />
            </clr-input-container>
          </form>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn btn-outline" (click)="applyOpen.set(false)">Cancel</button>
          <button type="button" class="btn btn-primary" [disabled]="busy() || !confirmMatches() || !canApply()" (click)="doApply()">
            {{ busy() ? 'Applying…' : 'Apply to ' + (run()?.apply_hosts?.length ?? 0) + ' host' + ((run()?.apply_hosts?.length ?? 0) === 1 ? '' : 's') }}
          </button>
        </div>
      </clr-modal>
    </div>
  `,
  styles: `
    .config-mgmt { max-width: 62rem; }
    .config-mgmt .page-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.6rem; }
    .config-mgmt .page-head h2 { margin: 0; }
    .config-mgmt > p.muted { margin: 0.2rem 0 1rem; font-size: 0.875rem; }
    .config-mgmt .block { margin-top: 2.5rem; }
    .config-mgmt .block h3 { margin: 0 0 0.6rem; font-size: 1rem; font-weight: 600; line-height: 1.5rem; }
    .config-mgmt .sm { font-size: 0.75rem; }
    .config-mgmt .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-variant-numeric: tabular-nums; font-size: 0.8125rem; }
    .config-mgmt .status { display: inline-flex; align-items: center; gap: 0.4rem; font-size: 0.875rem; }
    .config-mgmt .dot { width: 0.5rem; height: 0.5rem; border-radius: 50%; background: #8a979e; flex: none; display: inline-block; }
    .config-mgmt .tone-ok > .dot, .config-mgmt .dot.tone-ok { background: #2e7d32; }
    .config-mgmt .tone-warn > .dot, .config-mgmt .dot.tone-warn { background: #b26a00; }
    .config-mgmt .tone-info > .dot, .config-mgmt .dot.tone-info { background: #0072a3; }
    .config-mgmt .tone-bad > .dot, .config-mgmt .dot.tone-bad { background: #c62828; }
    .config-mgmt .tone-neutral > .dot, .config-mgmt .dot.tone-neutral { background: #8a979e; }
    body[cds-theme="dark"] .config-mgmt .tone-ok > .dot, body[cds-theme="dark"] .config-mgmt .dot.tone-ok { background: #6cc070; }
    body[cds-theme="dark"] .config-mgmt .tone-warn > .dot, body[cds-theme="dark"] .config-mgmt .dot.tone-warn { background: #e8b04a; }
    body[cds-theme="dark"] .config-mgmt .tone-info > .dot, body[cds-theme="dark"] .config-mgmt .dot.tone-info { background: #4aaed9; }
    body[cds-theme="dark"] .config-mgmt .tone-bad > .dot, body[cds-theme="dark"] .config-mgmt .dot.tone-bad { background: #ff7b72; }
    .config-mgmt .bad-text { color: #c62828; font-size: 0.875rem; }
    body[cds-theme="dark"] .config-mgmt .bad-text { color: #ff7b72; }
    .config-mgmt .row { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.6rem 1rem; padding: 0.8rem 0; border-top: 1px solid rgba(27, 42, 50, 0.1); }
    body[cds-theme="dark"] .config-mgmt .row { border-top-color: rgba(227, 233, 236, 0.12); }
    .config-mgmt .row-main { min-width: 0; flex: 1 1 16rem; }
    .config-mgmt .setup { padding: 0.4rem 0 1rem 0.8rem; border-left: 2px solid rgba(0, 114, 163, 0.4); margin-bottom: 0.8rem; }
    .config-mgmt .host-picks { display: flex; flex-wrap: wrap; gap: 0.2rem 1.2rem; margin-bottom: 0.6rem; }
    .config-mgmt .btns { display: flex; flex-wrap: wrap; gap: 0.6rem; align-items: center; }
    .config-mgmt .hosts { display: grid; gap: 0.6rem; }
    .config-mgmt .host { display: flex; flex-wrap: wrap; gap: 0.3rem 1rem; align-items: center; font-size: 0.875rem; }
    .config-mgmt .run-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.4rem 1rem; }
    .config-mgmt .run-head h3 { margin-bottom: 0.2rem; }
    .config-mgmt .chips { display: flex; flex-wrap: wrap; gap: 0.4rem; margin: 0.8rem 0; }
    .config-mgmt .chip { display: inline-flex; align-items: center; gap: 0.4rem; border: 1px solid rgba(27, 42, 50, 0.15); border-radius: 6px; padding: 0.15rem 0.5rem; font-size: 0.8125rem; }
    body[cds-theme="dark"] .config-mgmt .chip { border-color: rgba(227, 233, 236, 0.18); }
    .config-mgmt .block-label { margin: 0.9rem 0 0.3rem; font-size: 0.8125rem; font-weight: 600; }
    .config-mgmt .plain { margin: 0; padding-left: 1.2rem; font-size: 0.875rem; }
    .config-mgmt .apply-box { margin-top: 1rem; padding: 0.8rem 1rem; border: 1px solid rgba(27, 42, 50, 0.12); border-radius: 12px; display: grid; gap: 0.4rem; }
    body[cds-theme="dark"] .config-mgmt .apply-box { border-color: rgba(227, 233, 236, 0.14); }
    .config-mgmt .apply-box p { margin: 0; }
    .config-mgmt .log { margin: 0; max-height: 26rem; overflow: auto; padding: 0.6rem 0.8rem; border-radius: 8px; background: #f4f6f7; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.75rem; line-height: 1.45; white-space: pre-wrap; word-break: break-word; }
    body[cds-theme="dark"] .config-mgmt .log { background: #22333c; }
    .config-mgmt .ln.add { color: #2e7d32; }
    .config-mgmt .ln.del { color: #c62828; }
    .config-mgmt .ln.hunk { color: #0072a3; }
    .config-mgmt .ln.head { font-weight: 600; }
    .config-mgmt .ln.changed { color: #b26a00; }
    .config-mgmt .ln.bad { color: #c62828; }
    .config-mgmt .ln.muted { color: #5f6e76; }
    body[cds-theme="dark"] .config-mgmt .ln.add { color: #6cc070; }
    body[cds-theme="dark"] .config-mgmt .ln.del { color: #ff7b72; }
    body[cds-theme="dark"] .config-mgmt .ln.hunk { color: #4aaed9; }
    body[cds-theme="dark"] .config-mgmt .ln.changed { color: #e8b04a; }
    body[cds-theme="dark"] .config-mgmt .ln.bad { color: #ff7b72; }
    body[cds-theme="dark"] .config-mgmt .ln.muted { color: #93a3ab; }
    .config-mgmt .history { display: grid; }
    .config-mgmt .history-row { display: grid; grid-template-columns: minmax(10rem, 1.4fr) minmax(9rem, 1fr) auto minmax(8rem, 1fr); gap: 0.3rem 1rem; align-items: center; text-align: left; background: none; border: 0; border-top: 1px solid rgba(27, 42, 50, 0.1); padding: 0.6rem 0.2rem; color: inherit; cursor: pointer; font: inherit; }
    body[cds-theme="dark"] .config-mgmt .history-row { border-top-color: rgba(227, 233, 236, 0.12); }
    .config-mgmt .history-row:hover { background: rgba(0, 114, 163, 0.06); }
    @media (max-width: 600px) {
      .config-mgmt .history-row { grid-template-columns: 1fr; }
      .config-mgmt .block { margin-top: 2rem; }
    }
  `,
})
export class ConfigMgmtPage {
  private http = inject(HttpClient);
  private destroyRef = inject(DestroyRef);
  private ticks = refreshTicks();
  private poll?: Subscription;
  private offset = 0;

  protected readonly UNFINISHED = UNFINISHED;
  protected statusOf = statusOf;
  protected data = signal<PlaybooksState | null>(null);
  protected runs = signal<RunSummary[]>([]);
  protected loading = signal(true);
  protected busy = signal(false);
  protected message = signal<{ type: 'success' | 'danger'; text: string } | null>(null);
  protected selected = signal<string | null>(null);
  protected picked = signal<string[]>([]);
  protected run = signal<RunView | null>(null);
  protected logText = signal('');
  protected logLines = computed(() =>
    this.logText() ? this.logText().split('\n').map((text) => ({ text, tone: lineTone(text) })) : [],
  );
  protected now = signal(Date.now() / 1000);
  protected applyOpen = signal(false);
  protected confirmText = signal('');
  protected confirmMatches = computed(() => !!this.run() && this.confirmText() === this.run()!.playbook);

  constructor() {
    this.ticks.pipe(takeUntilDestroyed(this.destroyRef)).subscribe(() => this.load());
    timer(1000, 1000).pipe(takeUntilDestroyed(this.destroyRef)).subscribe(() => this.now.set(Date.now() / 1000));
    this.destroyRef.onDestroy(() => this.poll?.unsubscribe());
  }

  protected load(): void {
    this.http.get<PlaybooksState>('/api/config/playbooks').subscribe({
      next: (d) => {
        this.data.set(d);
        this.loading.set(false);
      },
      error: (e) => {
        this.loading.set(false);
        this.message.set({ type: 'danger', text: errorText(e) });
      },
    });
    this.http.get<{ runs: RunSummary[] }>('/api/config/runs').subscribe({
      next: (r) => this.runs.set(r.runs),
      error: () => this.runs.set([]),
    });
  }

  protected hostName(d: PlaybooksState, id: string): string {
    return d.hosts.find((h) => h.id === id)?.name ?? id;
  }

  protected setup(name: string): void {
    const book = this.data()?.playbooks.find((b) => b.name === name);
    this.selected.set(name);
    this.picked.set(book ? [...book.targets] : []);
  }

  protected toggle(host: string, on: boolean): void {
    this.picked.update((p) => (on ? [...p.filter((h) => h !== host), host] : p.filter((h) => h !== host)));
  }

  protected startCheck(book: PlaybookRow): void {
    this.busy.set(true);
    this.message.set(null);
    this.http.post<{ id: string; hosts: string[] }>('/api/config/check', {
      playbook: book.name,
      limit: this.picked(),
    }).subscribe({
      next: (r) => {
        this.busy.set(false);
        this.selected.set(null);
        this.message.set({ type: 'success', text: `Check started on ${r.hosts.length} host${r.hosts.length === 1 ? '' : 's'}.` });
        this.open(r.id);
        this.load();
      },
      error: (e) => {
        this.busy.set(false);
        this.message.set({ type: 'danger', text: errorText(e) });
      },
    });
  }

  /** Shows a run and follows it (status and log every 2 s) until it has finished and its log is read. */
  protected open(id: string): void {
    this.poll?.unsubscribe();
    this.offset = 0;
    this.logText.set('');
    this.run.set(null);
    this.applyOpen.set(false);
    this.poll = timer(0, 2000).pipe(
      switchMap(() => forkJoin({
        run: this.http.get<RunView>(`/api/config/runs/${id}`),
        log: this.http.get<{ offset: number; text: string }>(`/api/config/runs/${id}/log`,
          { params: new HttpParams().set('offset', String(this.offset)) }),
      })),
    ).subscribe({
      next: ({ run, log }) => {
        this.run.set(run);
        if (log.text) {
          this.logText.update((t) => t + log.text);
        }
        this.offset = log.offset;
        if (!UNFINISHED.includes(run.status) && !log.text) {
          this.poll?.unsubscribe();
          this.load();
        }
      },
      error: (e) => {
        this.poll?.unsubscribe();
        this.message.set({ type: 'danger', text: errorText(e) });
      },
    });
  }

  protected hostRows(r: RunView): { host: string; tone: Tone; text: string }[] {
    return Object.entries(r.hosts).map(([host, s]) => {
      if (s.unreachable) return { host, tone: 'bad' as Tone, text: 'unreachable' };
      if (s.failed) return { host, tone: 'bad' as Tone, text: 'failed' };
      if (s.changed) return { host, tone: 'warn' as Tone, text: r.mode === 'check' ? 'would change' : 'changed' };
      return { host, tone: 'ok' as Tone, text: 'ok' };
    });
  }

  protected windowLeft(): number {
    const until = this.run()?.apply_until ?? 0;
    return Math.max(0, until - this.now());
  }

  protected canApply(): boolean {
    const r = this.run();
    return !!r && r.mode === 'check' && (r.apply_hosts?.length ?? 0) > 0 && !!this.data()?.apply && this.windowLeft() > 0;
  }

  protected openApply(): void {
    this.confirmText.set('');
    this.applyOpen.set(true);
  }

  protected doApply(): void {
    const r = this.run();
    if (!r || !r.apply_hosts) {
      return;
    }
    this.busy.set(true);
    this.message.set(null);
    this.http.post<{ id: string; hosts: string[] }>('/api/config/apply', {
      check_id: r.id,
      hosts: r.apply_hosts,
      confirm: this.confirmText(),
    }).subscribe({
      next: (res) => {
        this.busy.set(false);
        this.applyOpen.set(false);
        this.message.set({ type: 'success', text: `Apply started on ${res.hosts.length} host${res.hosts.length === 1 ? '' : 's'}. A re-check follows.` });
        this.open(res.id);
        this.load();
      },
      error: (e) => {
        this.busy.set(false);
        this.message.set({ type: 'danger', text: errorText(e) });
      },
    });
  }

  protected clock(seconds: number): string {
    const m = Math.floor(seconds / 60);
    const s = Math.floor(seconds % 60);
    return `${m}:${String(s).padStart(2, '0')}`;
  }
}
