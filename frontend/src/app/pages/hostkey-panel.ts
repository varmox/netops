import { HttpClient } from '@angular/common/http';
import { Component, OnInit, inject, input, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { ClarityModule } from '@clr/angular';
import { firstValueFrom } from 'rxjs';
import { Auth, errorText } from '../auth';

/** POST /api/hostkeys/:id/scan */
interface ScanResult { host: string; port: number; type: string; fingerprint: string }
/** GET /api/hostkeys/:id (also returned by pin and remove) */
interface HostKeyStatus { host: string; port: number; pinned: string[] }

/**
 * The device's SSH host key: read it, compare its fingerprint with the device's own, pin it. The web shell and
 * Ansible connect only to a pinned key. Sits on the device page next to the SSH settings. Viewers see the status;
 * the controls are for administrators (the backend refuses the writes otherwise).
 */
@Component({
  selector: 'app-hostkey-panel',
  imports: [ClarityModule, RouterLink],
  template: `
    <section class="hostkey" aria-labelledby="hostkey-title">
      <div class="hk-head">
        <h4 id="hostkey-title">SSH host key</h4>
        @if (status(); as st) {
          @if (st.pinned.length) {
            <span class="status tone-ok"><span class="dot" aria-hidden="true"></span>Pinned</span>
          } @else {
            <span class="status tone-neutral"><span class="dot" aria-hidden="true"></span>Not pinned</span>
          }
        }
      </div>
      <p class="muted">The web shell and Ansible connect only to a host whose key is pinned here. Read the key, compare its
        fingerprint with the one the device reports itself, and pin it only when they are identical.</p>

      @if (message(); as m) {
        <clr-alert [clrAlertType]="m.type" [clrAlertClosable]="true" (clrAlertClosedChange)="message.set(null)" clrAlertSize="sm">
          <clr-alert-item><span class="alert-text">{{ m.text }}</span></clr-alert-item>
        </clr-alert>
      }

      @if (status(); as st) {
        <p class="muted sm">{{ st.host }}:{{ st.port }}</p>
        @for (fp of st.pinned; track fp) {
          <p class="mono fp">{{ fp }}</p>
        }
      }

      @if (auth.isAdmin()) {
        @if (scanned(); as s) {
          <div class="scan">
            <p>{{ s.type }} key, read just now from {{ s.host }}:{{ s.port }}:</p>
            <p class="mono fp">{{ s.fingerprint }}</p>
            <p class="muted sm">Compare this with the fingerprint the device shows itself (on its own console or admin page, or
              <span class="mono">ssh-keygen -lf</span> on a Linux host). Pin it only if they are identical.</p>
            @if (confirm() === 'pin') {
              <p>Pin this key? Connections will then be accepted only from this key.</p>
              <div class="row">
                <button type="button" class="btn btn-sm btn-primary" [disabled]="busy()" (click)="pin()">Pin key</button>
                <button type="button" class="btn btn-sm btn-outline" (click)="confirm.set(null)">Cancel</button>
              </div>
            } @else {
              <div class="row">
                <button type="button" class="btn btn-sm btn-primary" [disabled]="busy()" (click)="confirm.set('pin')">Pin this key</button>
                <button type="button" class="btn btn-sm btn-outline" (click)="discard()">Discard</button>
              </div>
            }
          </div>
        }

        @if (confirm() === 'remove') {
          <p>Remove the pinned key? The web shell and Ansible stop connecting to this host until a key is pinned again.</p>
          <div class="row">
            <button type="button" class="btn btn-sm btn-danger" [disabled]="busy()" (click)="remove()">Remove key</button>
            <button type="button" class="btn btn-sm btn-outline" (click)="confirm.set(null)">Cancel</button>
          </div>
        }

        <div class="row">
          @if (!scanned()) {
            <button type="button" class="btn btn-sm btn-outline" [disabled]="busy()" (click)="scan()">
              {{ busy() ? 'Reading…' : 'Read host key' }}
            </button>
          }
          @if (status()?.pinned?.length) {
            @if (confirm() !== 'remove') {
              <button type="button" class="btn btn-sm btn-link" [disabled]="busy()" (click)="confirm.set('remove')">Remove pinned key</button>
            }
            @if (shell()) {
              <a class="btn btn-sm btn-primary" [routerLink]="['/devices', deviceId(), 'shell']">Open shell</a>
            }
          }
        </div>
      }
    </section>
  `,
  styles: `
    .hostkey { margin-top: 1.5rem; }
    .hk-head { display: flex; flex-wrap: wrap; align-items: center; gap: 0.4rem 0.8rem; }
    .hk-head h4 { margin: 0; }
    .status { display: inline-flex; align-items: center; gap: 0.4rem; font-size: 0.875rem; }
    .dot { width: 0.5rem; height: 0.5rem; border-radius: 50%; background: #8a979e; flex: none; }
    .tone-ok > .dot { background: #2e7d32; }
    body[cds-theme="dark"] .tone-ok > .dot { background: #6cc070; }
    .sm { font-size: 0.78rem; }
    .fp { word-break: break-all; margin: 0.25rem 0; }
    .scan { margin: 0.75rem 0; padding: 0.75rem 1rem; border: 1px solid var(--clr-color-neutral-300, #d5dbde); border-radius: 8px; }
    .scan p { margin: 0.25rem 0; }
    .row { display: flex; flex-wrap: wrap; gap: 0.5rem 0.75rem; align-items: center; margin-top: 0.5rem; }
    .row .btn { margin: 0; }
  `,
})
export class HostkeyPanel implements OnInit {
  /** The device id (route param / inventory id). */
  readonly deviceId = input.required<string>();
  /** The device has a shell target (device.shell from the API): enables "Open shell" once a key is pinned. */
  readonly shell = input(false);
  private http = inject(HttpClient);
  protected auth = inject(Auth);

  protected status = signal<HostKeyStatus | null>(null);
  protected scanned = signal<ScanResult | null>(null);
  protected confirm = signal<'pin' | 'remove' | null>(null);
  protected busy = signal(false);
  protected message = signal<{ type: 'success' | 'danger' | 'info'; text: string } | null>(null);

  ngOnInit(): void {
    this.http.get<HostKeyStatus>(`/api/hostkeys/${this.enc()}`).subscribe({
      next: (st) => this.status.set(st),
      error: (e) => this.message.set({ type: 'danger', text: errorText(e) }),
    });
  }

  protected async scan(): Promise<void> {
    this.busy.set(true);
    this.message.set(null);
    try {
      this.scanned.set(await firstValueFrom(this.http.post<ScanResult>(`/api/hostkeys/${this.enc()}/scan`, {})));
    } catch (e) {
      this.message.set({ type: 'danger', text: errorText(e) });
    } finally {
      this.busy.set(false);
    }
  }

  protected discard(): void {
    this.scanned.set(null);
    this.confirm.set(null);
  }

  protected async pin(): Promise<void> {
    const s = this.scanned();
    if (!s) return;
    this.busy.set(true);
    try {
      const st = await firstValueFrom(this.http.post<HostKeyStatus>(`/api/hostkeys/${this.enc()}/pin`, { fingerprint: s.fingerprint }));
      this.status.set(st);
      this.discard();
      this.message.set({ type: 'success', text: 'Host key pinned. The web shell can now connect to this device.' });
    } catch (e) {
      // 409 here means the host now presents a different key: read it again before pinning anything.
      this.discard();
      this.message.set({ type: 'danger', text: errorText(e) });
    } finally {
      this.busy.set(false);
    }
  }

  protected async remove(): Promise<void> {
    this.busy.set(true);
    try {
      const st = await firstValueFrom(this.http.delete<HostKeyStatus>(`/api/hostkeys/${this.enc()}`));
      this.status.set(st);
      this.confirm.set(null);
      this.message.set({ type: 'info', text: 'Pinned key removed.' });
    } catch (e) {
      this.message.set({ type: 'danger', text: errorText(e) });
    } finally {
      this.busy.set(false);
    }
  }

  private enc(): string {
    return encodeURIComponent(this.deviceId());
  }
}
