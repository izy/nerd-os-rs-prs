import { Component, EventEmitter, Input, OnInit, Output } from '@angular/core';
import { HttpErrorResponse } from '@angular/common/http';
import { NbToastrService } from '@nebular/theme';
import { TranslateService } from '@ngx-translate/core';
import { map, switchMap } from 'rxjs/operators';
import { Observable } from 'rxjs';
import { SystemService } from '../../services/system.service';
import { OtpAuthService, EnsureOtpResult } from '../../services/otp-auth.service';
import { IProfile, IProfiles, IProfileSettings } from '../../models/IProfiles';
import { ISettingsV2 } from '../../models/ISettingsV2';

/**
 * One row above the settings: pick a profile and apply it, save the
 * values of the form as a new profile, delete one.
 */
@Component({
  selector: 'app-profiles',
  templateUrl: './profiles.component.html',
  styleUrls: ['./profiles.component.scss'],
})
export class ProfilesComponent implements OnInit {
  /** the device (e.g. http://192.168.0.5, from the swarm); '': this one */
  @Input() uri = '';
  /** a profile was applied: the settings changed */
  @Output() applied = new EventEmitter<number>();
  /** a profile was picked in the dropdown: show its settings, nothing applied */
  @Output() picked = new EventEmitter<IProfileSettings>();
  /** the profile settings of the form's values; completes without a value
   * when they are invalid or the user cancels. Without it "+" takes the
   * device's saved settings. */
  @Input() current: (() => Observable<IProfileSettings>) | null = null;

  public profiles: IProfile[] = [];
  public max = 5;
  public active: number | null = null;
  /** the profile shown in the dropdown (an entry of `profiles`) */
  public selected: IProfile | null = null;

  /** the name input of "+" is open */
  public adding = false;
  public newName = '';

  constructor(
    private system: SystemService,
    private otpAuth: OtpAuthService,
    private toastr: NbToastrService,
    private translate: TranslateService,
  ) { }

  ngOnInit(): void {
    this.system.getProfiles(this.uri).subscribe({ next: p => this.set(p), error: () => { } });
  }

  /** Takes a new list; keeps the selection if that profile is still there,
   * else selects the active one (or the first). */
  private set(p: IProfiles, select?: number): void {
    const prev = this.selected;
    this.profiles = p.profiles ?? [];
    this.max = p.max ?? 5;
    this.active = p.active ?? null;
    const same = (a: IProfile, b: IProfile) =>
      a.name === b.name && JSON.stringify(a.settings) === JSON.stringify(b.settings);
    this.selected =
      (select !== undefined ? this.profiles[select] : undefined)
      ?? (prev ? this.profiles.find(q => same(q, prev)) : undefined)
      ?? (this.active !== null ? this.profiles[this.active] : undefined)
      ?? this.profiles[0]
      ?? null;
  }

  private get selectedIndex(): number {
    return this.selected ? this.profiles.indexOf(this.selected) : -1;
  }

  public get canAdd(): boolean {
    return this.profiles.length < this.max;
  }

  /** The profile settings of the device's saved settings. */
  private fromSettings(c: ISettingsV2): IProfileSettings {
    return {
      frequency: c.frequency,
      coreVoltage: c.coreVoltage,
      fans: (c.fans ?? []).map(f => ({
        mode: f.mode, manualSpeed: f.manualSpeed, overheatTemp: f.overheatTemp,
        pid: { targetTemp: f.pid.targetTemp, p: f.pid.p, i: f.pid.i, d: f.pid.d },
      })),
    };
  }

  /** The user picked a profile in the dropdown. */
  public pick(p: IProfile | null): void {
    if (p) this.picked.emit(p.settings);
  }

  public startAdd(): void {
    this.newName = '';
    this.adding = true;
  }

  /** "+": the values of the form as a new profile. Nothing is applied. */
  public add(): void {
    const name = this.newName.trim();
    if (!name) return;
    const settings$ = this.current
      ? this.current()
      : this.system.getSettingsV2(this.uri).pipe(map(c => this.fromSettings(c)));
    settings$.pipe(
      switchMap(settings => this.store$([...this.profiles, { name, settings }])),
    ).subscribe({
      next: p => {
        this.set(p, (p.profiles?.length ?? 1) - 1);
        this.adding = false;
        this.toastr.success(this.translate.instant('PROFILES.SAVED'), this.translate.instant('COMMON.SUCCESS'));
      },
      error: err => this.failed(err),
    });
  }

  public remove(): void {
    const i = this.selectedIndex;
    if (i < 0) return;
    const list = this.profiles.filter((_, j) => j !== i);
    this.store$(list).subscribe({
      next: p => {
        this.selected = null;
        this.set(p);
        this.toastr.success(this.translate.instant('PROFILES.DELETED'), this.translate.instant('COMMON.SUCCESS'));
      },
      error: err => this.failed(err),
    });
  }

  private store$(list: IProfile[]) {
    return this.otpAuth.ensureOtp$(
      this.uri,
      this.translate.instant('SECURITY.OTP_TITLE'),
      this.translate.instant('SECURITY.OTP_HINT'),
    ).pipe(
      switchMap(({ totp }: EnsureOtpResult) => this.system.updateProfiles(list, totp, this.uri)),
    );
  }

  private failed(err: HttpErrorResponse): void {
    const msg = typeof err?.error === 'string' && err.error ? err.error : this.translate.instant('PROFILES.SAVE_FAILED');
    this.toastr.danger(msg, this.translate.instant('COMMON.ERROR'));
  }

  public apply(): void {
    const i = this.selectedIndex;
    if (i < 0) return;
    this.system.applyProfile(i, this.uri).subscribe({
      next: r => {
        this.active = r.id;
        this.applied.emit(r.id);
        this.toastr.success(
          this.translate.instant('PROFILES.APPLIED', { name: r.name }),
          this.translate.instant('COMMON.SUCCESS'));
      },
      error: () => {
        this.toastr.danger(this.translate.instant('PROFILES.APPLY_FAILED'), this.translate.instant('COMMON.ERROR'));
      },
    });
  }
}
