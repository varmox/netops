import { HttpClient } from '@angular/common/http';
import { AfterViewInit, Component, ElementRef, OnDestroy, computed, inject, input, signal, viewChild } from '@angular/core';
import { RouterLink } from '@angular/router';
import { ClarityModule } from '@clr/angular';
import { FitAddon } from '@xterm/addon-fit';
import { Terminal } from '@xterm/xterm';
import { firstValueFrom } from 'rxjs';
import { errorText } from '../auth';

interface ShellTicket { ticket: string; ttl: number; idle_minutes: number; max_minutes: number }
type State = 'connecting' | 'open' | 'closed';

const STATE: Record<State, { tone: string; text: string }> = {
  connecting: { tone: 'tone-neutral', text: 'Connecting' },
  open: { tone: 'tone-ok', text: 'Connected' },
  closed: { tone: 'tone-neutral', text: 'Closed' },
};

/** Web shell to a device: xterm.js <-> WebSocket <-> asyncssh on the NetOps host. Admins only. */
@Component({
  selector: 'app-shell',
  imports: [ClarityModule, RouterLink],
  template: `
    <a [routerLink]="['/devices', id()]" class="muted">← {{ id() }}</a>
    <div class="page-head">
      <h2>Shell · {{ id() }}</h2>
      <div class="actions">
        <span class="status" [class]="'status ' + view().tone"><span class="dot" aria-hidden="true"></span>{{ view().text }}</span>
        @if (state() === 'closed') {
          <button type="button" class="btn btn-sm btn-primary" (click)="connect()">Reconnect</button>
        } @else {
          <button type="button" class="btn btn-sm btn-outline" (click)="disconnect()">Disconnect</button>
        }
      </div>
    </div>
    <p class="muted">Every session is recorded in the audit log (start, end, duration). It ends after
      {{ idle() }} minutes without input, or after {{ max() }} minutes in total.</p>
    @if (error(); as e) {
      <clr-alert clrAlertType="danger" [clrAlertClosable]="false"><clr-alert-item><span class="alert-text">{{ e }}</span></clr-alert-item></clr-alert>
    }
    <!-- The padding sits on the frame: xterm's fit addon measures the terminal's parent without subtracting the
         parent's padding, so padding on that element made it size one row/column too many and clipped the prompt. -->
    <div class="term-frame"><div class="term" #term></div></div>
  `,
  styles: `
    .actions { display: flex; flex-wrap: wrap; gap: 0.75rem; align-items: center; }
    .actions .btn { margin: 0; }
    .status { display: inline-flex; align-items: center; gap: 0.4rem; }
    .dot { width: 0.5rem; height: 0.5rem; border-radius: 50%; background: #8a979e; flex: none; }
    .tone-ok > .dot { background: #2e7d32; }
    body[cds-theme="dark"] .tone-ok > .dot { background: #6cc070; }
    .term-frame { height: calc(100vh - 260px); min-height: 320px; border-radius: 8px; overflow: hidden;
      border: 1px solid var(--clr-color-neutral-300, #d5dbde); background: #0f1a20; padding: 8px 4px 8px 12px;
      box-sizing: border-box; }
    .term { width: 100%; height: 100%; }
  `,
})
export class ShellPage implements AfterViewInit, OnDestroy {
  readonly id = input.required<string>();
  private http = inject(HttpClient);
  private el = viewChild.required<ElementRef<HTMLDivElement>>('term');

  protected state = signal<State>('closed');
  protected view = computed(() => STATE[this.state()]);
  protected error = signal<string | null>(null);
  protected idle = signal(15);
  protected max = signal(120);

  private term?: Terminal;
  private fit = new FitAddon();
  private ws?: WebSocket;
  private resize = new ResizeObserver(() => this.fitNow());
  // Set in ngOnDestroy: a ticket that arrives after leaving the page must not open a socket nobody closes.
  private destroyed = false;

  ngAfterViewInit(): void {
    this.term = new Terminal({
      cursorBlink: true, fontSize: 13, scrollback: 5000, convertEol: false,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
      theme: { background: '#0f1a20', foreground: '#e3e9ec', cursor: '#4aaed9', selectionBackground: '#2f4a57' },
    });
    this.term.loadAddon(this.fit);
    this.term.open(this.el().nativeElement);
    this.fitNow();
    this.resize.observe(this.el().nativeElement);
    this.term.onData((d) => this.send({ t: 'in', d }));
    this.term.onResize(({ cols, rows }) => this.send({ t: 'resize', c: cols, r: rows }));
    this.connect();
  }

  /** Ask for a one-time ticket (a normal write: session + admin), then open the socket with it. */
  protected async connect(): Promise<void> {
    if (this.state() !== 'closed' || this.destroyed) return;
    this.dropSocket();
    this.error.set(null);
    this.state.set('connecting');
    try {
      const t = await firstValueFrom(this.http.post<ShellTicket>(`/api/shell/${encodeURIComponent(this.id())}/ticket`, {}));
      this.idle.set(t.idle_minutes);
      this.max.set(t.max_minutes);
      if (this.destroyed) return;
      const proto = location.protocol === 'https:' ? 'wss' : 'ws';
      const ws = new WebSocket(`${proto}://${location.host}/api/shell/ws?ticket=${encodeURIComponent(t.ticket)}`);
      ws.binaryType = 'arraybuffer';
      ws.onopen = () => {
        if (this.ws !== ws) return;
        this.state.set('open');
        this.send({ t: 'resize', c: this.term!.cols, r: this.term!.rows });
        this.term!.focus();
      };
      ws.onmessage = (e) => {
        if (this.ws === ws) this.term!.write(typeof e.data === 'string' ? e.data : new Uint8Array(e.data));
      };
      ws.onclose = (e) => {
        if (this.ws !== ws) return;   // an older socket closing late
        this.state.set('closed');
        this.ws = undefined;
        if (e.code === 4403) {
          this.error.set('The shell was refused: the session, the administrator role or the origin check failed.');
        } else if (e.code !== 1000 && e.code !== 1005) {
          this.error.set('The connection to the shell closed unexpectedly. Reconnect to try again.');
        }
        this.term?.write('\r\n\x1b[90m[connection closed]\x1b[0m\r\n');
      };
      this.ws = ws;
    } catch (e) {
      this.state.set('closed');
      this.error.set(errorText(e));
    }
  }

  protected disconnect(): void {
    this.ws?.close();
  }

  private send(m: object): void {
    if (this.ws?.readyState === WebSocket.OPEN) this.ws.send(JSON.stringify(m));
  }

  private fitNow(): void {
    try { this.fit.fit(); } catch { /* not visible yet */ }
  }

  /** Close and forget the current socket (its late events are ignored). */
  private dropSocket(): void {
    const old = this.ws;
    this.ws = undefined;
    old?.close();
  }

  ngOnDestroy(): void {
    this.destroyed = true;
    this.resize.disconnect();
    this.dropSocket();
    this.term?.dispose();
  }
}
