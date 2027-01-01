import { HttpClient } from '@angular/common/http';
import { Component, DestroyRef, ViewEncapsulation, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { ClarityModule } from '@clr/angular';
import { EMPTY, Subject, catchError, merge, switchMap, timer } from 'rxjs';
import { AgoPipe, refreshTicks } from '../ui';

export type Confidence = 'high' | 'medium' | 'low' | 'manual' | 'none';
type Tone = 'ok' | 'warn' | 'info' | 'neutral';

/** One row of GET /api/discovery/devices. */
export interface DiscoveredDevice {
  key: string;
  ip: string;
  mac: string;
  name: string;
  hostname: string;
  device_id: string | null;
  known: boolean;
  status: string | null;
  port: string | null;
  vendor: string;
  random_mac: boolean;
  ports: number[];
  mdns_services: string[];
  ssdp_type: string;
  first_seen: number | null;
  passive_seen: number | null;
  category: string;
  category_label: string;
  label: string;
  model: string;
  confidence: Confidence;
  score: number | null;
  reasons: string[];
}

/** GET /api/discovery/devices. Times are unix seconds. */
export interface DiscoveryState {
  time: number | null;
  devices: DiscoveredDevice[];
  agent: { running: boolean; last_write: number | null; mdns: boolean | null; ssdp: boolean | null; errors: string[]; hosts: number };
  oui: { exists: boolean; age_days: number | null; entries: Record<string, number>; source: 'manuf' | 'builtin'; file: string; malformed: number };
  status: { time: number | null; error: string | null; count: number; new: number };
  categories: Record<string, string>;
}

const DAY = 86400;

const CONFIDENCE: Record<Confidence, { tone: Tone; text: string }> = {
  high: { tone: 'ok', text: 'high' },
  medium: { tone: 'warn', text: 'medium' },
  low: { tone: 'neutral', text: 'low' },
  none: { tone: 'neutral', text: 'none' },
  manual: { tone: 'info', text: 'set by hand' },
};

/**
 * Discovered devices (mDNS/UPnP agent + ARP/DHCP/passive sources) shown below the managed inventory.
 * Its own HTTP calls, like the security page. Styles are unscoped and prefixed with .discovered so the
 * body[cds-theme="dark"] rules actually match.
 */
@Component({
  selector: 'app-discovered-devices',
  imports: [ClarityModule, FormsModule, AgoPipe],
  encapsulation: ViewEncapsulation.None,
  template: `
    <section class="discovered" aria-labelledby="discovered-title">
      <div class="disc-head">
        <div>
          <h3 id="discovered-title">Discovered</h3>
          <p class="muted">Devices seen on the network, including ones not in the inventory. Guessed categories can be set by hand.</p>
        </div>
        <button type="button" class="btn btn-sm btn-outline" [disabled]="refreshing()" (click)="refreshScan()">
          <cds-icon shape="refresh"></cds-icon> {{ refreshing() ? 'Scanning…' : 'Refresh' }}
        </button>
      </div>

      @if (message(); as m) {
        <clr-alert [clrAlertType]="m.type" [clrAlertClosable]="true" (clrAlertClosedChange)="message.set(null)">
          <clr-alert-item><span class="alert-text">{{ m.text }}</span></clr-alert-item>
        </clr-alert>
      }

      @if (data(); as s) {
        <p class="summary">
          {{ devices().length }} devices · {{ unknownCount() }} unknown · {{ newCount() }} new in 24 h
          @if (s.status.time ?? s.time; as t) { · last refresh {{ t | ago }} } @else { · not refreshed yet }
        </p>
        @if (s.status.error) {
          <p><span class="status tone-warn"><span class="dot" aria-hidden="true"></span>Last refresh failed: {{ s.status.error }}</span></p>
        }

        <div class="status-row">
          <div class="item">
            <span class="muted">mDNS/UPnP agent</span>
            @if (s.agent.running) {
              <span class="status tone-ok"><span class="dot" aria-hidden="true"></span>running</span>
            } @else {
              <span class="status tone-warn"><span class="dot" aria-hidden="true"></span>not running</span>
              <span class="muted sm">start with: <span class="mono">docker compose --profile discovery up -d</span></span>
            }
          </div>
          <div class="item">
            <span class="muted">Vendor database</span>
            @if (s.oui.source === 'manuf') {
              <span class="status tone-ok"><span class="dot" aria-hidden="true"></span>Wireshark, {{ ouiTotal(s.oui.entries) }} entries</span>
              @if (s.oui.age_days !== null) { <span class="muted sm">{{ s.oui.age_days }} days old</span> }
            } @else {
              <span class="status tone-neutral"><span class="dot" aria-hidden="true"></span>built-in (small)</span>
            }
            <button type="button" class="btn btn-sm btn-link" [disabled]="ouiBusy()" (click)="updateOui()">
              {{ ouiBusy() ? 'Updating…' : 'Update vendor database' }}
            </button>
          </div>
        </div>
        @for (err of s.agent.errors; track $index) {
          <p class="muted sm">{{ err }}</p>
        }

        <div class="filters">
          <input class="clr-input filter-text" type="search" name="discText" aria-label="Filter devices"
                 placeholder="Name, IP, MAC, vendor or label" [ngModel]="text()" (ngModelChange)="text.set($event)" />
          <select class="clr-select" name="discCategory" aria-label="Category" [ngModel]="category()" (ngModelChange)="category.set($event)">
            <option value="">All categories</option>
            @for (c of categoryOptions(); track c[0]) { <option [value]="c[0]">{{ c[1] }}</option> }
          </select>
          <clr-toggle-wrapper class="toggle">
            <input type="checkbox" clrToggle name="discOnly" [ngModel]="onlyUnknown()" (ngModelChange)="onlyUnknown.set($event)" />
            <label>Only unknown/new</label>
          </clr-toggle-wrapper>
        </div>

        <clr-datagrid [clrDgLoading]="loading()">
          <clr-dg-column>Name</clr-dg-column>
          <clr-dg-column>Category</clr-dg-column>
          <clr-dg-column>IP</clr-dg-column>
          <clr-dg-column>
            <ng-container *clrDgHideableColumn="{ hidden: true }">MAC</ng-container>
          </clr-dg-column>
          <clr-dg-column>
            <ng-container *clrDgHideableColumn="{ hidden: true }">Vendor</ng-container>
          </clr-dg-column>
          <clr-dg-column>
            <ng-container *clrDgHideableColumn="{ hidden: true }">Port</ng-container>
          </clr-dg-column>
          <clr-dg-column>
            <ng-container *clrDgHideableColumn="{ hidden: true }">First seen</ng-container>
          </clr-dg-column>
          <clr-dg-column>Managed</clr-dg-column>

          <clr-dg-row *clrDgItems="let d of visible()" [clrDgItem]="d">
            <clr-dg-cell>
              <div>{{ d.name || d.hostname || d.ip }}
                @if (isNew(d)) { <span class="label label-info">new</span> }
              </div>
              @if (d.hostname && d.hostname !== d.name) { <div class="muted sm">{{ d.hostname }}</div> }
            </clr-dg-cell>
            <clr-dg-cell>
              <div>{{ d.category_label }}</div>
              @if (d.label) { <div class="muted sm">{{ d.label }}</div> }
              @let cf = conf(d.confidence);
              <span class="status" [class]="'status tone-' + cf.tone" title="Confidence"><span class="dot" aria-hidden="true"></span>{{ cf.text }}</span>
            </clr-dg-cell>
            <clr-dg-cell class="mono">{{ d.ip }}</clr-dg-cell>
            <clr-dg-cell class="mono">
              {{ d.mac || '–' }}
              @if (d.random_mac) { <span class="muted sm">randomized</span> }
            </clr-dg-cell>
            <clr-dg-cell>{{ d.vendor || '–' }}</clr-dg-cell>
            <clr-dg-cell>{{ d.port || '–' }}</clr-dg-cell>
            <clr-dg-cell>{{ d.first_seen | ago }}</clr-dg-cell>
            <clr-dg-cell>
              @if (d.known || d.device_id) {
                <cds-icon shape="check" aria-label="Managed"></cds-icon>
              } @else {
                <span class="muted">–</span>
              }
            </clr-dg-cell>
          </clr-dg-row>

          <!-- Detail pane: why the category was guessed, plus a manual override -->
          <ng-template [(clrIfDetail)]="detail" let-d>
            <clr-dg-detail>
              <clr-dg-detail-header>{{ d.name || d.ip }}</clr-dg-detail-header>
              <clr-dg-detail-body>
                <p class="muted"><span class="mono">{{ d.ip }}</span>@if (d.mac) { · <span class="mono">{{ d.mac }}</span> }</p>
                @if (d.reasons.length) {
                  <p class="block-label">Why</p>
                  <ul class="reasons">
                    @for (r of d.reasons; track $index) { <li>{{ r }}</li> }
                  </ul>
                }
                @if (d.mdns_services.length) {
                  <p class="block-label">mDNS services</p>
                  <div class="chips">
                    @for (svc of d.mdns_services; track $index) { <span class="chip mono">{{ svc }}</span> }
                  </div>
                }
                <clr-stack-view>
                  <clr-stack-block><clr-stack-label>Model</clr-stack-label><clr-stack-content>{{ d.model || '–' }}</clr-stack-content></clr-stack-block>
                  <clr-stack-block><clr-stack-label>SSDP type</clr-stack-label><clr-stack-content>{{ d.ssdp_type || '–' }}</clr-stack-content></clr-stack-block>
                  <clr-stack-block><clr-stack-label>Open ports</clr-stack-label><clr-stack-content>{{ d.ports.length ? d.ports.join(', ') : '–' }}</clr-stack-content></clr-stack-block>
                  <clr-stack-block><clr-stack-label>Seen passively</clr-stack-label><clr-stack-content>{{ d.passive_seen | ago }}</clr-stack-content></clr-stack-block>
                </clr-stack-view>

                <form clrForm class="override">
                  <clr-select-container>
                    <label>Category</label>
                    <select clrSelect name="override" [ngModel]="draft()" (ngModelChange)="draft.set($event)">
                      <option value="">Automatic</option>
                      @for (c of categoryOptions(); track c[0]) { <option [value]="c[0]">{{ c[1] }}</option> }
                    </select>
                    <clr-control-helper>Automatic uses the guess above. A category set by hand is kept on refresh.</clr-control-helper>
                  </clr-select-container>
                </form>
                <button type="button" class="btn btn-sm btn-primary" [disabled]="saving()" (click)="saveCategory(d)">
                  {{ saving() ? 'Saving…' : 'Save category' }}
                </button>
              </clr-dg-detail-body>
            </clr-dg-detail>
          </ng-template>

          <clr-dg-placeholder>{{ devices().length ? 'No device matches the filter.' : 'No devices yet — the first scan runs a minute after start.' }}</clr-dg-placeholder>
          <clr-dg-footer>
            <clr-dg-pagination #pagination [clrDgPageSize]="10">
              <clr-dg-page-size [clrPageSizeOptions]="[10, 25, 50]">Devices per page</clr-dg-page-size>
              {{ pagination.firstItem + 1 }}–{{ pagination.lastItem + 1 }} of {{ pagination.totalItems }} devices
            </clr-dg-pagination>
          </clr-dg-footer>
        </clr-datagrid>
      } @else if (loading()) {
        <p class="muted">Loading discovered devices…</p>
      }
    </section>
  `,
  styles: `
    .discovered { margin-top: 2.5rem; }
    .discovered h3 { margin: 0 0 0.2rem; font-size: 1rem; font-weight: 600; line-height: 1.5rem; }
    .discovered .disc-head { display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between; gap: 0.8rem; margin-bottom: 0.8rem; }
    .discovered .disc-head p { margin: 0; font-size: 0.875rem; }
    .discovered .summary { margin: 0 0 0.6rem; font-size: 0.875rem; }
    .discovered .sm { font-size: 0.75rem; }
    .discovered .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-variant-numeric: tabular-nums; font-size: 0.8125rem; }
    .discovered .status-row { display: flex; flex-wrap: wrap; gap: 0.4rem 1.6rem; align-items: center; font-size: 0.875rem; margin-bottom: 0.8rem; }
    .discovered .status-row .item { display: flex; flex-wrap: wrap; align-items: center; gap: 0.3rem 0.6rem; }
    .discovered .status { display: inline-flex; align-items: center; gap: 0.4rem; }
    .discovered .dot { width: 0.5rem; height: 0.5rem; border-radius: 50%; background: #8a979e; flex: none; }
    .discovered .tone-ok > .dot { background: #2e7d32; }
    .discovered .tone-warn > .dot { background: #b26a00; }
    .discovered .tone-info > .dot { background: #0072a3; }
    .discovered .tone-neutral > .dot { background: #8a979e; }
    body[cds-theme="dark"] .discovered .tone-ok > .dot { background: #6cc070; }
    body[cds-theme="dark"] .discovered .tone-warn > .dot { background: #e8b04a; }
    body[cds-theme="dark"] .discovered .tone-info > .dot { background: #4aaed9; }
    body[cds-theme="dark"] .discovered .tone-neutral > .dot { background: #7d8c93; }
    .discovered .filters { display: flex; flex-wrap: wrap; align-items: center; gap: 0.6rem 1rem; margin-bottom: 0.8rem; }
    .discovered .filter-text { flex: 1 1 16rem; min-width: 0; max-width: 28rem; }
    .discovered .filters .clr-select { width: auto; min-width: 10rem; }
    .discovered .toggle { margin: 0; }
    .discovered .block-label { margin: 0.8rem 0 0.3rem; font-size: 0.8125rem; font-weight: 600; }
    .discovered .reasons { margin: 0; padding-left: 1.2rem; font-size: 0.875rem; }
    .discovered .chips { display: flex; flex-wrap: wrap; gap: 0.3rem; }
    .discovered .chip { border: 1px solid rgba(27, 42, 50, 0.15); border-radius: 6px; padding: 0.05rem 0.45rem; font-size: 0.75rem; }
    body[cds-theme="dark"] .discovered .chip { border-color: rgba(227, 233, 236, 0.18); }
    .discovered .override { margin: 0.8rem 0; }
    .discovered clr-dg-cell { word-break: break-word; }
    @media (max-width: 600px) {
      .discovered .filter-text, .discovered .filters .clr-select { flex: 1 1 100%; max-width: none; }
    }
  `,
})
export class DiscoveredDevices {
  private http = inject(HttpClient);
  private destroyRef = inject(DestroyRef);
  private ticks = refreshTicks();
  /** Emits when the list should be fetched again (after a scan, an OUI update or a save). */
  private reload$ = new Subject<void>();

  protected data = signal<DiscoveryState | null>(null);
  protected loading = signal(true);
  protected refreshing = signal(false);
  protected ouiBusy = signal(false);
  protected saving = signal(false);
  protected message = signal<{ type: 'success' | 'danger'; text: string } | null>(null);

  // Filters.
  protected text = signal('');
  protected category = signal('');
  protected onlyUnknown = signal(false);

  protected devices = computed(() => this.data()?.devices ?? []);
  protected categoryOptions = computed(() => Object.entries(this.data()?.categories ?? {}));
  protected visible = computed(() => {
    const q = this.text().trim().toLowerCase();
    const cat = this.category();
    const only = this.onlyUnknown();
    return this.devices().filter((d) => {
      if (cat && d.category !== cat) return false;
      if (only && !(d.category === 'unknown' || this.isNew(d))) return false;
      if (q && !haystack(d).includes(q)) return false;
      return true;
    });
  });
  protected unknownCount = computed(() => this.devices().filter((d) => d.category === 'unknown').length);
  protected newCount = computed(() => this.devices().filter((d) => this.isNew(d)).length);

  // Row detail. The setter resets the override draft to the device's current manual setting.
  private current: DiscoveredDevice | null = null;
  protected draft = signal('');
  protected get detail(): DiscoveredDevice | null {
    return this.current;
  }
  protected set detail(d: DiscoveredDevice | null) {
    this.current = d;
    this.draft.set(d?.confidence === 'manual' ? d.category : '');
  }

  constructor() {
    merge(this.ticks, this.reload$).pipe(
      switchMap(() => this.http.get<DiscoveryState>('/api/discovery/devices').pipe(
        catchError((e) => {
          this.loading.set(false);
          this.message.set({ type: 'danger', text: e.error?.detail ?? 'Could not load discovered devices.' });
          return EMPTY;
        }),
      )),
      takeUntilDestroyed(this.destroyRef),
    ).subscribe((s) => {
      this.data.set(s);
      this.loading.set(false);
      // Keep the open detail pane on the fresh object, without resetting an in-progress override.
      if (this.current) {
        const key = this.current.key;
        this.current = s.devices.find((d) => d.key === key) ?? null;
      }
    });
  }

  protected isNew(d: DiscoveredDevice): boolean {
    return d.first_seen != null && Date.now() / 1000 - d.first_seen < DAY;
  }

  protected conf(c: Confidence): { tone: Tone; text: string } {
    return CONFIDENCE[c] ?? CONFIDENCE.none;
  }

  protected ouiTotal(entries: Record<string, number>): number {
    return Object.values(entries).reduce((a, b) => a + b, 0);
  }

  /** Starts a scan, then fetches the result about 3 s later. */
  protected refreshScan(): void {
    this.refreshing.set(true);
    this.http.post<{ started: boolean }>('/api/discovery/refresh', {}).subscribe({
      next: () => timer(3000).pipe(takeUntilDestroyed(this.destroyRef)).subscribe(() => {
        this.refreshing.set(false);
        this.reload$.next();
      }),
      error: (e) => {
        this.refreshing.set(false);
        this.message.set({ type: 'danger', text: e.error?.detail ?? 'Could not start a scan.' });
      },
    });
  }

  protected updateOui(): void {
    this.ouiBusy.set(true);
    this.message.set(null);
    this.http.post<{ ok: boolean; entries: number; error: string | null }>('/api/discovery/oui/refresh', {}).subscribe({
      next: (r) => {
        this.ouiBusy.set(false);
        this.message.set(r.ok
          ? { type: 'success', text: `Vendor database updated: ${r.entries} entries.` }
          : { type: 'danger', text: `Vendor database not updated: ${r.error ?? 'unknown error'}.` });
        this.reload$.next();
      },
      error: (e) => {
        this.ouiBusy.set(false);
        this.message.set({ type: 'danger', text: e.error?.detail ?? 'Could not update the vendor database.' });
      },
    });
  }

  /** Sends the override; an empty draft means Automatic (null). */
  protected saveCategory(d: DiscoveredDevice): void {
    const value = this.draft() || null;
    this.saving.set(true);
    this.message.set(null);
    this.http.put(`/api/discovery/devices/${encodeURIComponent(d.key)}/category`, { category: value }).subscribe({
      next: () => {
        this.saving.set(false);
        this.message.set({ type: 'success', text: value ? `${d.name || d.ip} set to ${this.data()?.categories[value] ?? value}.` : `${d.name || d.ip} back to automatic.` });
        this.reload$.next();
      },
      error: (e) => {
        this.saving.set(false);
        this.message.set({ type: 'danger', text: e.error?.detail ?? 'Could not save the category.' });
      },
    });
  }
}

function haystack(d: DiscoveredDevice): string {
  return [d.name, d.hostname, d.ip, d.mac, d.vendor, d.label].join(' ').toLowerCase();
}
