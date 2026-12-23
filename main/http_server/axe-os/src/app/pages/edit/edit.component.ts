import { HttpErrorResponse } from '@angular/common/http';
import { Component, Input, OnInit, TemplateRef, ViewChild } from '@angular/core';
import { FormBuilder, FormGroup, Validators } from '@angular/forms';
import { switchMap, startWith, tap, catchError, of, EMPTY, Observable, ReplaySubject } from 'rxjs';
import { LoadingService } from '../../services/loading.service';
import { SystemService } from '../../services/system.service';
import { eASICModel } from '../../models/enum/eASICModel';
import { NbToastrService, NbDialogService, NbDialogRef } from '@nebular/theme';
import { LocalStorageService } from 'src/app/services/local-storage.service';
import { OtpAuthService, EnsureOtpResult, EnsureOtpOptions } from '../../services/otp-auth.service';
import { TranslateService } from '@ngx-translate/core';
import { ActivatedRoute } from '@angular/router';
import { IStratum } from 'src/app/models/IStratum';
import { ISettingsV2, ISettingsV2Fan } from '../../models/ISettingsV2';
import { IProfileSettings } from '../../models/IProfiles';

// A pool host without a port: a hostname, an IPv4 address, or an IPv6
// address (optionally in brackets). A single colon means host:port.
const POOL_HOST_PATTERN = /^(?:[^:]*|\[[0-9a-fA-F:.]+\]|[0-9a-fA-F.]*:[0-9a-fA-F.]*:[0-9a-fA-F:.]*)$/;

enum SupportLevel { Safe = 0, Advanced = 1, Pro = 2 }

@Component({
  selector: 'app-edit',
  templateUrl: './edit.component.html',
  styleUrls: ['./edit.component.scss']
})
export class EditComponent implements OnInit {
  public supportLevel: SupportLevel = SupportLevel.Safe;

  public form!: FormGroup;

  public dialogRef!: NbDialogRef<any>; // Store reference
  @ViewChild('warningDialog') private warningDialog!: TemplateRef<any>;
  /** the profile settings of the device's saved settings, as compared by
   * profileKey(): the form differs from them while this is not the key of
   * the form */
  private savedProfile: string | null = null;
  /** what "proceed anyway" of the unsafe settings warning continues with */
  private afterWarning: () => void = () => this.runSaveWithOptionalOtp();

  public frequencyOptions: { name: string; value: number }[] = [];
  // GBT block sizes (kB of transactions) with the time a found block takes
  // to the node (measured on a Q1373 over Wi-Fi, ~340 kB/s)
  public gbtBlockSizes = [
    { kb: 0, key: 'SETTINGS.GBT_BLOCK_EMPTY', time: '~0.1 s' },
    { kb: 64, size: '64 kB', time: '~0.3 s' },
    { kb: 256, size: '256 kB', time: '~1 s' },
    { kb: 512, size: '512 kB', time: '~1.6 s' },
    { kb: 1000, size: '1 MB', time: '~3 s' },
    { kb: 2000, size: '2 MB', time: '~6 s' },
    { kb: 4000, key: 'SETTINGS.GBT_BLOCK_FULL', time: '5-11 s' },
  ];
  public voltageOptions: { name: string; value: number }[] = [];

  public firmwareUpdateProgress: number | null = null;
  public websiteUpdateProgress: number | null = null;

  public dontShowWarning: boolean = false;

  public eASICModel = eASICModel;
  public asicModel!: eASICModel;

  public defaultFrequency: number = 0;
  public defaultCoreVoltage: number = 0;
  public defaultVrFrequency: number = 0;
  public fanCount: number = 1;

  public lastCoinbaseVerifyMode: number = 1;
  public lastFallbackCoinbaseVerifyMode: number = 1;

  // WiFi scan
  public apActive = false;
  public wifiScanning = false;
  public wifiScanResults: { ssid: string; rssi: number; authmode: number }[] = [];

  toggleCoinbaseVerify(enabled: boolean, controlName: string, lastRef: 'lastCoinbaseVerifyMode' | 'lastFallbackCoinbaseVerifyMode') {
    const ctrl = this.form.controls[controlName];
    if (enabled) {
      ctrl.setValue(this[lastRef]);
    } else {
      this[lastRef] = ctrl.value;
      ctrl.setValue(0);
    }
  }
  public fanLabels: string[] = ['Fan 1', 'Fan 2'];

  public ecoFrequency: number = 0;
  public ecoCoreVoltage: number = 0;

  private originalSettings!: any;

  public otpEnabled = false;
  public hasCanExtension = false;
  private pendingTotp: string | undefined;
  /** the pools were swapped: on saving, the device swaps their passwords too */
  private swapPasswords = false;

  private asicFrequencyValues: number[] = [];
  private asicVoltageValues: number[] = [];

  private rebootRequiredFields = new Set<string>([
    'flipScreen',
    'invertScreen',
    'hostname',
    'ntpDhcp',
    'ssid',
    'wifiPass',
    'invertFanPolarity',
    'stratumDifficulty',
    'stratumKeep',
    'canMaster',
  ]);

  @Input() uri = '';

  constructor(
    private fb: FormBuilder,
    private systemService: SystemService,
    private toastrService: NbToastrService,
    private loadingService: LoadingService,
    private localStorageService: LocalStorageService,
    private dialogService: NbDialogService,
    private otpAuth: OtpAuthService,
    private translate: TranslateService,
    private route: ActivatedRoute,
  ) { }

  /**
   * Scroll to a config card by id once it exists AND its position has settled.
   * The form loads async and the nb-tabset / fields render in later ticks, which
   * shifts the target down; scrolling before that settles lands short. So we wait
   * until the card's viewport offset is unchanged between two checks, then scroll.
   */
  private scrollToSectionWhenReady(elementId: string, attempts = 0, lastTop: number | null = null): void {
    const el = document.getElementById(elementId);
    if (!el) {
      if (attempts < 60) {
        setTimeout(() => this.scrollToSectionWhenReady(elementId, attempts + 1, null), 150);
      }
      return;
    }
    const top = Math.round(el.getBoundingClientRect().top);
    if (lastTop === null || top !== lastTop) {
      // layout still shifting — wait for it to stabilise before scrolling
      if (attempts < 60) {
        setTimeout(() => this.scrollToSectionWhenReady(elementId, attempts + 1, top), 150);
      }
      return;
    }
    // Position stable -> scroll, then re-assert once after the smooth scroll.
    el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    setTimeout(() => {
      const e = document.getElementById(elementId);
      if (e) e.scrollIntoView({ behavior: 'auto', block: 'start' });
    }, 500);
    el.classList.add('cfg-highlight');
    setTimeout(() => el.classList.remove('cfg-highlight'), 2400);
  }

  ngOnInit(): void {

    // Deep-link from the home dashboard pencils: ?section=pool|asic scrolls to
    // the matching config card once the (async-loaded) form has rendered.
    this.route.queryParams.subscribe(params => {
      const section = params['section'];
      const id = section === 'pool' ? 'cfg-pool' : section === 'asic' ? 'cfg-profiles' : null;
      if (id) this.scrollToSectionWhenReady(id);
    });

    this.loadSettings();
  }

  /** Loads the device's settings into the form (again after a profile was applied). */
  public loadSettings(): void {
    this.systemService.getSettingsV2(this.uri)
      .pipe(this.loadingService.lockUIUntilComplete())
      .subscribe((info: ISettingsV2) => {
        this.originalSettings = structuredClone(info);
        this.swapPasswords = false;

        this.originalSettings["poolMode"] = info.poolMode ?? 0;
        this.originalSettings["stratumProtocol"] = info.pools?.[0]?.protocol ?? 0;
        this.originalSettings["fallbackStratumProtocol"] = info.pools?.[1]?.protocol ?? 0;
        this.originalSettings["canMaster"] = info.can?.enabled ? 1 : 0;

        this.otpEnabled = !!info.otp;
        this.apActive = !!info.apActive;
        this.hasCanExtension = !!info.can.hasExtension;

        this.asicModel = info.asicModel;

        this.defaultFrequency = info.defaultFrequency ?? 0;
        this.defaultCoreVoltage = info.defaultCoreVoltage ?? 0;

        this.ecoFrequency = info.ecoFrequency ?? undefined;
        this.ecoCoreVoltage = info.ecoCoreVoltage ?? undefined;

        this.asicFrequencyValues = info.frequencyOptions ?? [];
        this.asicVoltageValues = info.voltageOptions ?? [];

        this.defaultVrFrequency = info.defaultVrFrequency ?? undefined;

        this.fanCount = info.fans?.length ?? 1;
        this.fanLabels = info.fans?.map((f: ISettingsV2Fan, i: number) => f.label || `Fan ${i + 1}`) ?? ['Fan 1', 'Fan 2'];
        const fan1cfg = info.fans?.[1];

        const freqBase = this.asicFrequencyValues.map(v => {
          let suffix = '';
          if (v === this.defaultFrequency) suffix = ' (default)';
          if (this.ecoFrequency != null && v === this.ecoFrequency) suffix = ' (eco)';
          return { name: `${v}${suffix}`, value: v };
        });

        const voltBase = this.asicVoltageValues.map(v => {
          let suffix = '';
          if (v === this.defaultCoreVoltage) suffix = ' (default)';
          if (this.ecoCoreVoltage != null && v === this.ecoCoreVoltage) suffix = ' (eco)';
          return { name: `${v}${suffix}`, value: v };
        });

        // Build dropdowns and, if needed, append the current custom value
        this.frequencyOptions = this.assembleDropdownOptions(freqBase, info.frequency);
        this.voltageOptions = this.assembleDropdownOptions(voltBase, info.coreVoltage);

        // Build the form (Min/Max for volt/freq will be set dynamically right after)
        this.form = this.fb.group({
          stratumKeep: [info.stratumKeep == 1],
          canMaster: [info.can.enabled == true],
          flipScreen: [info.flipScreen == 1],
          invertScreen: [info.invertScreen == 1],
          autoScreenOff: [info.autoScreenOff == 1],
          autoScreenOffTimeout: [info.autoScreenOffTimeout ?? 30, [
            Validators.required,
            Validators.min(5),
            Validators.max(3600)
          ]],
          customMempoolEnabled: [!!info.mempoolCustom],
          mempoolUrl: [info.mempoolUrl || 'https://mempool.space'],
          ntpDhcp: [!!info.ntpDhcp],
          headerInfo: [!!info.headerInfo],
          timeFormat: [this.localStorageService.getItem('timeFormat') || '24h'],
          stratumURL: [info.pools[0].url, [
            Validators.required,
            Validators.pattern(/^(?!.*stratum\+tcp:\/\/).*$/),
            Validators.pattern(POOL_HOST_PATTERN),
          ]],
          stratumPort: [info.pools[0].port, [
            Validators.required,
            Validators.pattern(/^[^:]*$/),
            Validators.min(0),
            Validators.max(65535)
          ]],
          stratumUser: [info.pools[0].user, [Validators.required]],
          stratumPassword: ['*****', [Validators.required]],
          stratumEnonceSubscribe: [info.pools[0].enonceSubscribe == 1],
          stratumTLS: [info.pools[0].tls == 1],
          coinbaseVerifyMode: [info.pools[0].coinbaseVerifyMode ?? 0],
          coinbaseMaxFee: [info.pools[0].coinbaseMaxFee ?? 3.0],
          coinbaseVerifyForce: [info.pools[0].coinbaseVerifyForce ?? false],
          gbtBlockSize: [info.pools[0].gbtBlockSize ?? 512],

          fallbackStratumURL: [info.pools[1].url, [
            Validators.pattern(/^(?!.*stratum\+tcp:\/\/).*$/),
            Validators.pattern(POOL_HOST_PATTERN),
          ]],
          fallbackStratumPort: [info.pools[1].port, [
            Validators.pattern(/^[^:]*$/),
            Validators.min(0),
            Validators.max(65535)
          ]],
          fallbackStratumUser: [info.pools[1].user],
          fallbackStratumPassword: ['*****'],
          fallbackStratumEnonceSubscribe: [info.pools[1].enonceSubscribe == 1],
          fallbackStratumTLS: [info.pools[1].tls == 1],
          fallbackCoinbaseVerifyMode: [info.pools[1].coinbaseVerifyMode ?? 0],
          fallbackCoinbaseMaxFee: [info.pools[1].coinbaseMaxFee ?? 3],
          fallbackCoinbaseVerifyForce: [info.pools[1].coinbaseVerifyForce ?? false],
          fallbackGbtBlockSize: [info.pools[1].gbtBlockSize ?? 512],

          hostname: [info.hostname, [Validators.required]],
          ssid: [info.ssid, [Validators.required]],
          wifiPass: ['*****'],

          coreVoltage: [info.coreVoltage, [Validators.min(info.absMinCoreVoltage || 1005), Validators.max(info.absMaxCoreVoltage || 1400), Validators.required]],
          frequency: [info.frequency, [Validators.required]],
          jobInterval: [info.jobInterval, [Validators.required]],
          stratumDifficulty: [info.stratumDifficulty, [Validators.required, Validators.min(1)]],

          stratumProtocol: [info.pools[0].protocol ?? 0, [Validators.required]],   // 0 = V1, 1 = V2
          fallbackStratumProtocol: [info.pools[1].protocol ?? 0],
          sv2AuthorityPubkey: [info.pools[0].sv2AuthorityPubkey ?? ''],
          fallbackSv2AuthorityPubkey: [info.pools[1].sv2AuthorityPubkey ?? ''],
          sv2ChannelType: [info.pools[0].sv2ChannelType ?? 0],                      // 0 = Extended, 1 = Standard
          fallbackSv2ChannelType: [info.pools[1].sv2ChannelType ?? 0],
          sv2RequireAuth: [info.pools[0].sv2RequireAuth ?? false],
          fallbackSv2RequireAuth: [info.pools[1].sv2RequireAuth ?? false],

          poolMode: [info.poolMode ?? 0, [Validators.required]],                   // 0 = Failover, 1 = Dual
          poolBalance: [info.poolBalance ?? 50, [                                   // Anteil PRIMARY in %
            Validators.required,
            Validators.min(0),
            Validators.max(100),
          ]],

          autofanspeed: [info.fans[0]?.mode ?? 0, [Validators.required]],
          pidTargetTemp: [info.fans[0]?.pid?.targetTemp ?? 55, [
            Validators.min(30),
            Validators.max(80),
            Validators.required
          ]],
          pidP: [info.fans[0]?.pid?.p ?? 6, [
            Validators.min(0),
            Validators.max(100),
            Validators.required
          ]],
          pidI: [info.fans[0]?.pid?.i ?? 0.1, [
            Validators.min(0),
            Validators.max(10),
            Validators.required
          ]],
          pidD: [info.fans[0]?.pid?.d ?? 10, [
            Validators.min(0),
            Validators.max(100),
            Validators.required
          ]],
          invertFanPolarity: [info.invertFanPolarity == 1, [Validators.required]],
          pidUseMax: [info.pidUseMax ?? true],
          manualFanSpeed: [info.fans[0]?.manualSpeed ?? 100, [Validators.required]],
          overheat_temp: [info.fans[0]?.overheatTemp ?? 70, [
            Validators.min(40),
            Validators.max(90),
            Validators.required
          ]],
          vrFrequency: [info.vrFrequency, [
            Validators.min(1000),
            Validators.max(100000),
            Validators.pattern(/^\d+$/),   // only ints
            Validators.required,
          ]],
          otpEnabled: [info.otp],

          fan1Mode: [fan1cfg?.mode ?? 3, [Validators.required]],
          fan1ManualSpeed: [fan1cfg?.manualSpeed ?? 100, [Validators.min(0), Validators.max(100), Validators.required]],
          fan1OverheatTemp: [fan1cfg?.overheatTemp ?? 70, [Validators.min(40), Validators.max(90), Validators.required]],
          fan1PidTargetTemp: [fan1cfg?.pid?.targetTemp ?? 65, [Validators.min(30), Validators.max(80), Validators.required]],
          fan1PidP: [fan1cfg?.pid?.p ?? 6, [Validators.min(0), Validators.max(100), Validators.required]],
          fan1PidI: [fan1cfg?.pid?.i ?? 0.1, [Validators.min(0), Validators.max(10), Validators.required]],
          fan1PidD: [fan1cfg?.pid?.d ?? 10, [Validators.min(0), Validators.max(100), Validators.required]],
        });

        this.lastCoinbaseVerifyMode = info.pools[0].coinbaseVerifyMode || 1;
        this.lastFallbackCoinbaseVerifyMode = info.pools[1].coinbaseVerifyMode || 1;

        this.form.controls['autofanspeed'].valueChanges
          .pipe(startWith(this.form.controls['autofanspeed'].value))
          .subscribe(() => this.updatePIDFieldStates());

        this.form.controls['fan1Mode'].valueChanges
          .pipe(startWith(this.form.controls['fan1Mode'].value))
          .subscribe(() => this.updateFan1FieldStates());

        this.updatePIDFieldStates();
        this.updateFan1FieldStates();
        this.savedProfile = this.profileKey(this.formProfile());

        // the usual port with the protocol: a node's RPC (8332) or Stratum
        // (3333), unless one was entered by hand
        for (const [proto, port] of [['stratumProtocol', 'stratumPort'], ['fallbackStratumProtocol', 'fallbackStratumPort']]) {
          this.form.controls[proto].valueChanges.subscribe((v) => {
            const c = this.form.controls[port];
            if (v === 2 && Number(c.value) === 3333) {
              c.setValue(8332);
            } else if (v !== 2 && Number(c.value) === 8332) {
              c.setValue(3333);
            }
          });
        }

      });
  }

  private updatePIDFieldStates(): void {
    const mode = this.form.controls['autofanspeed'].value;
    const enable = (ctrl: string) => this.form.controls[ctrl]?.enable({ emitEvent: false });
    const disable = (ctrl: string) => this.form.controls[ctrl]?.disable({ emitEvent: false });

    if (mode === 0) {
      enable('manualFanSpeed');
      disable('pidTargetTemp');
      disable('pidP');
      disable('pidI');
      disable('pidD');
    } else if (mode === 1) {
      disable('manualFanSpeed');
      disable('pidTargetTemp');
      disable('pidP');
      disable('pidI');
      disable('pidD');
    } else if (mode === 2) {
      disable('manualFanSpeed');
      enable('pidTargetTemp');
      if (this.supportLevel >= 1) {
        enable('pidP');
        enable('pidI');
        enable('pidD');
      } else {
        disable('pidP');
        disable('pidI');
        disable('pidD');
      }
    }
  }

  private updateFan1FieldStates(): void {
    const mode = this.form.controls['fan1Mode'].value;
    const enable = (ctrl: string) => this.form.controls[ctrl]?.enable({ emitEvent: false });
    const disable = (ctrl: string) => this.form.controls[ctrl]?.disable({ emitEvent: false });

    if (mode === 3) {
      // LINKED — disable fan1-controls; overheatTemp stays enabled (VReg shutdown threshold)
      enable('fan1OverheatTemp');
      disable('fan1ManualSpeed');
      disable('fan1PidTargetTemp');
      disable('fan1PidP');
      disable('fan1PidI');
      disable('fan1PidD');
    } else if (mode === 0) {
      // MANUAL
      enable('fan1ManualSpeed');
      enable('fan1OverheatTemp');
      disable('fan1PidTargetTemp');
      disable('fan1PidP');
      disable('fan1PidI');
      disable('fan1PidD');
    } else if (mode === 2) {
      // PID
      disable('fan1ManualSpeed');
      enable('fan1OverheatTemp');
      enable('fan1PidTargetTemp');
      if (this.supportLevel >= 1) {
        enable('fan1PidP');
        enable('fan1PidI');
        enable('fan1PidD');
      } else {
        disable('fan1PidP');
        disable('fan1PidI');
        disable('fan1PidD');
      }
    }
  }

  /** The fans[] array of the form's values (raw, disabled fields included). */
  private fansOf(f: any): any[] {
    const fans: any[] = [
      {
        mode: f.autofanspeed,
        manualSpeed: f.manualFanSpeed,
        overheatTemp: f.overheat_temp,
        pid: { targetTemp: f.pidTargetTemp, p: f.pidP, i: f.pidI, d: f.pidD }
      }
    ];
    if (this.fanCount > 1) {
      fans.push({
        mode: f.fan1Mode,
        manualSpeed: f.fan1ManualSpeed,
        overheatTemp: f.fan1OverheatTemp,
        pid: { targetTemp: f.fan1PidTargetTemp, p: f.fan1PidP, i: f.fan1PidI, d: f.fan1PidD }
      });
    }
    return fans;
  }

  /**
   * The profile settings of the form's values, for "+" of the profiles: the
   * same checks as saving (valid fields, the unsafe settings warning). Emits
   * nothing when a field is invalid or the warning is cancelled.
   */
  public profileSettings = (): Observable<IProfileSettings> => {
    const fields = [
      'frequency', 'coreVoltage',
      'autofanspeed', 'manualFanSpeed', 'overheat_temp', 'pidTargetTemp', 'pidP', 'pidI', 'pidD',
      'fan1Mode', 'fan1ManualSpeed', 'fan1OverheatTemp', 'fan1PidTargetTemp', 'fan1PidP', 'fan1PidI', 'fan1PidD',
    ];
    if (fields.some(n => this.form.controls[n]?.invalid)) {
      this.toastrService.danger(this.translate.instant('PROFILES.INVALID'), this.translate.instant('COMMON.ERROR'));
      return EMPTY;
    }
    const settings = this.formProfile();
    const result = new ReplaySubject<IProfileSettings>(1);
    this.warnIfUnsafe(this.warningDialog, () => {
      result.next(settings);
      result.complete();
    });
    return result;
  };

  /** The profile settings of the form's values. */
  private formProfile(): IProfileSettings {
    const f = this.form.getRawValue();
    return { frequency: f.frequency, coreVoltage: f.coreVoltage, fans: this.fansOf(f) };
  }

  /** Profile settings as a string to compare, numbers typed in as text included. */
  private profileKey(s: IProfileSettings): string {
    const n = (v: any) => Number(v);
    return JSON.stringify({
      frequency: n(s.frequency),
      coreVoltage: n(s.coreVoltage),
      fans: (s.fans ?? []).map(f => ({
        mode: n(f.mode), manualSpeed: n(f.manualSpeed), overheatTemp: n(f.overheatTemp),
        pid: [n(f.pid?.targetTemp), n(f.pid?.p), n(f.pid?.i), n(f.pid?.d)],
      })),
    });
  }

  /** The mining settings of the form differ from the device's saved ones. */
  public get miningUnapplied(): boolean {
    return !!this.form && this.savedProfile !== null && this.profileKey(this.formProfile()) !== this.savedProfile;
  }

  /** Shows a profile picked in the dropdown in the form, without applying it. */
  public showProfile(s: IProfileSettings): void {
    const set = (name: string, v: any) => {
      if (v !== undefined && v !== null) this.form.controls[name]?.setValue(v);
    };
    set('frequency', s.frequency);
    set('coreVoltage', s.coreVoltage);
    const names = [
      ['autofanspeed', 'manualFanSpeed', 'overheat_temp', 'pidTargetTemp', 'pidP', 'pidI', 'pidD'],
      ['fan1Mode', 'fan1ManualSpeed', 'fan1OverheatTemp', 'fan1PidTargetTemp', 'fan1PidP', 'fan1PidI', 'fan1PidD'],
    ];
    (s.fans ?? []).slice(0, this.fanCount).forEach((f, i) => {
      const [mode, manual, overheat, target, p, ii, d] = names[i];
      set(mode, f.mode);
      set(manual, f.manualSpeed);
      set(overheat, f.overheatTemp);
      set(target, f.pid?.targetTemp);
      set(p, f.pid?.p);
      set(ii, f.pid?.i);
      set(d, f.pid?.d);
    });
    this.buildAsicOptions();
  }

  public updateSystem(totp?: string) {
    const f = this.form.getRawValue();

    // Client-only preference
    if (f.timeFormat) {
      this.localStorageService.setItem('timeFormat', f.timeFormat);
      window.dispatchEvent(new CustomEvent('timeFormatChanged', { detail: f.timeFormat }));
    }

    // Build pools[] array matching GET /api/v2/settings structure
    const pool0: any = {
      url: f.stratumURL,
      port: f.stratumPort,
      user: f.stratumUser,
      enonceSubscribe: !!f.stratumEnonceSubscribe,
      tls: !!f.stratumTLS,
      protocol: f.stratumProtocol,
      sv2AuthorityPubkey: f.sv2AuthorityPubkey,
      sv2ChannelType: f.sv2ChannelType,
      sv2RequireAuth: !!f.sv2RequireAuth,
      coinbaseVerifyMode: f.coinbaseVerifyMode,
      coinbaseMaxFee: f.coinbaseMaxFee,
      coinbaseVerifyForce: !!f.coinbaseVerifyForce,
      gbtBlockSize: f.gbtBlockSize,
    };
    if (f.stratumPassword !== '*****') pool0.password = f.stratumPassword;

    const pool1: any = {
      url: f.fallbackStratumURL,
      port: f.fallbackStratumPort,
      user: f.fallbackStratumUser,
      enonceSubscribe: !!f.fallbackStratumEnonceSubscribe,
      tls: !!f.fallbackStratumTLS,
      protocol: f.fallbackStratumProtocol,
      sv2AuthorityPubkey: f.fallbackSv2AuthorityPubkey,
      sv2ChannelType: f.fallbackSv2ChannelType,
      sv2RequireAuth: !!f.fallbackSv2RequireAuth,
      coinbaseVerifyMode: f.fallbackCoinbaseVerifyMode,
      coinbaseMaxFee: f.fallbackCoinbaseMaxFee,
      coinbaseVerifyForce: !!f.fallbackCoinbaseVerifyForce,
      gbtBlockSize: f.fallbackGbtBlockSize,
    };
    if (f.fallbackStratumPassword !== '*****') pool1.password = f.fallbackStratumPassword;

    const fans = this.fansOf(f);

    // Build v2 payload
    const payload: any = {
      // Network
      hostname: f.hostname,
      ssid: f.ssid,
      // ASIC
      frequency: f.frequency,
      coreVoltage: f.coreVoltage,
      vrFrequency: f.vrFrequency,
      jobInterval: f.jobInterval,
      stratumDifficulty: f.stratumDifficulty,
      // Stratum
      poolMode: f.poolMode,
      poolBalance: f.poolBalance,
      stratumKeep: f.stratumKeep ? 1 : 0,
      pools: [pool0, pool1],
      swapPoolPasswords: this.swapPasswords,
      // Fans
      fans,
      invertFanPolarity: !!f.invertFanPolarity,
      pidUseMax: !!f.pidUseMax,
      // Mempool
      mempoolCustom: !!f.customMempoolEnabled,
      mempoolUrl: f.customMempoolEnabled ? f.mempoolUrl : '',
      ntpDhcp: !!f.ntpDhcp,
      headerInfo: !!f.headerInfo,
      // Display
      flipScreen: !!f.flipScreen,
      invertScreen: !!f.invertScreen,
      autoScreenOff: !!f.autoScreenOff,
      autoScreenOffTimeout: Number(f.autoScreenOffTimeout),
      // CAN
      canMaster: !!f.canMaster,
    };

    // WiFi password — allow empty, strip masked
    const wifiPass = f.wifiPass == null ? '' : f.wifiPass;
    if (wifiPass !== '*****') payload.wifiPass = wifiPass;

    return this.systemService.updateSettingsV2(this.uri, payload, totp);
  }

  get requiresReboot(): boolean {
    if (!this.form || !this.originalSettings) return false;

    const current = this.form.getRawValue();

    for (const key of this.rebootRequiredFields) {
      if (!(key in current)) {
        continue;
      }

      const currentValue = this.normalizeValue(current[key]);
      const originalValue = this.normalizeValue(this.originalSettings[key]);

      // Masked password fields: unchanged if still '*****', changed otherwise
      if (typeof currentValue === 'string' && currentValue === '*****') {
        continue;
      }
      // Fields not present in original settings (e.g. wifiPass):
      // if we got past the '*****' check, the user has typed something new
      if (originalValue === undefined || originalValue === null) {
        return true;
      }

      if (currentValue !== originalValue) {
        //console.log(`Mismatch on key: ${key}`, currentValue, originalValue);
        return true;
      }
    }

    return false;
  }

  private normalizeValue(value: any): any {
    if (typeof value === 'boolean') {
      return value ? 1 : 0;
    }
    return value;
  }

  showStratumPassword: boolean = false;
  toggleStratumPasswordVisibility() {
    this.showStratumPassword = !this.showStratumPassword;
  }

  showFallbackStratumPassword: boolean = false;
  toggleFallbackStratumPasswordVisibility() {
    this.showFallbackStratumPassword = !this.showFallbackStratumPassword;
  }

  showWifiPassword: boolean = false;
  toggleWifiPasswordVisibility() {
    this.showWifiPassword = !this.showWifiPassword;
  }

  public setDevToolsOpen(supportLevel: number) {
    this.supportLevel = supportLevel;
    console.log('Advanced Mode:', supportLevel);
    this.buildAsicOptions();
  }

  /** The frequency and voltage lists, with the form's values as "(custom)" entries if needed. */
  private buildAsicOptions(): void {
    const freqBase = this.asicFrequencyValues.map(v => {
      let suffix = '';
      if (v === this.defaultFrequency) suffix = ' (default)';
      if (this.ecoFrequency != null && v === this.ecoFrequency) suffix = ' (eco)';
      return { name: `${v}${suffix}`, value: v };
    });

    const voltBase = this.asicVoltageValues.map(v => {
      let suffix = '';
      if (v === this.defaultCoreVoltage) suffix = ' (default)';
      if (this.ecoCoreVoltage != null && v === this.ecoCoreVoltage) suffix = ' (eco)';
      return { name: `${v}${suffix}`, value: v };
    });

    this.frequencyOptions = this.assembleDropdownOptions(freqBase, this.form.controls['frequency'].value);
    this.voltageOptions = this.assembleDropdownOptions(voltBase, this.form.controls['coreVoltage'].value);

    this.updatePIDFieldStates();
    this.updateFan1FieldStates();
  }

  public isVoltageTooHigh(): boolean {
    if (!this.asicVoltageValues.length) return false;
    const maxVoltage = Math.max(...this.asicVoltageValues);
    return this.form?.controls['coreVoltage'].value > maxVoltage;
  }

  public isFrequencyTooHigh(): boolean {
    if (!this.asicFrequencyValues.length) return false;
    const maxFrequency = Math.max(...this.asicFrequencyValues);
    return this.form?.controls['frequency'].value > maxFrequency;
  }

  public checkVoltageLimit(): void {
    this.form.controls['coreVoltage'].updateValueAndValidity({ emitEvent: false });
  }

  public checkFrequencyLimit(): void {
    this.form.controls['frequency'].updateValueAndValidity({ emitEvent: false });
  }

  /**
   * Dynamically assemble dropdown options, including custom values.
   * @param predefined The predefined options.
   * @param currentValue The current value to include as a custom option if needed.
   */
  private assembleDropdownOptions(predefined: { name: string, value: number }[], currentValue: number): { name: string, value: number }[] {
    const options = [...predefined];
    if (!options.some(option => option.value === currentValue)) {
      options.push({
        name: `${currentValue} (custom)`,
        value: currentValue
      });
    }
    return options;
  }

  public restart() {
    this.otpAuth.ensureOtp$(
      this.uri,
      this.translate.instant('SECURITY.OTP_TITLE'),
      this.translate.instant('SECURITY.OTP_HINT'),
      { disableOtp: true },
    )
      .pipe(
        switchMap(({ totp }: EnsureOtpResult) =>
          this.systemService.restart("", totp).pipe(
            // drop session on reboot
            tap(() => this.otpAuth.clearSession()),
            this.loadingService.lockUIUntilComplete()
          )
        ),
        catchError((err: HttpErrorResponse) => {
          console.log(err);
          this.toastrService.danger(this.translate.instant('SYSTEM.RESTART_FAILED'), this.translate.instant('COMMON.ERROR'));
          return of(null);
        })
      )
      .subscribe(res => {
        if (res !== null) {
          this.toastrService.success(this.translate.instant('SYSTEM.RESTART_SUCCESS'), this.translate.instant('COMMON.SUCCESS'));
        }
      });
  }

  // Function to check if settings are unsafe
  public hasUnsafeSettings(): boolean {
    return this.isVoltageTooHigh() || this.isFrequencyTooHigh();
  }

  // Open warning modal unless user disabled it
  public confirmSave(dialog: TemplateRef<any>): void {
    this.warnIfUnsafe(dialog, () => this.runSaveWithOptionalOtp());
  }

  /** Runs proceed, after the unsafe settings warning if that applies. */
  private warnIfUnsafe(dialog: TemplateRef<any>, proceed: () => void): void {
    if (!this.localStorageService.getBool('hideUnsafeSettingsWarning') && this.hasUnsafeSettings()) {
      this.afterWarning = proceed;
      this.dialogRef = this.dialogService.open(dialog, { closeOnBackdropClick: false });
    } else {
      proceed();
    }
  }

  // Save preference and close modal
  public saveAfterWarning(): void {
    if (this.dontShowWarning) {
      this.localStorageService.setBool('hideUnsafeSettingsWarning', true);
    }
    this.dialogRef.close();
    this.afterWarning();
  }

  get wrapAroundTime(): number {
    const freq = this.form.get('vrFrequency')?.value;
    if (!freq || freq <= 0) {
      return 0;
    }
    const wrap = 65536 / freq; // seconds
    return wrap;
  }

  private runSaveWithOptionalOtp(): void {
    const saving = this.profileKey(this.formProfile());
    this.otpAuth.ensureOtp$(
      this.uri,
      this.translate.instant('SECURITY.OTP_TITLE'),
      this.translate.instant('SECURITY.OTP_HINT')
    )
      .pipe(
        switchMap(({ totp }: EnsureOtpResult) =>
          this.updateSystem(totp).pipe(this.loadingService.lockUIUntilComplete())
        ),
      )
      .subscribe({
        next: () => {
          this.savedProfile = saving;
          this.swapPasswords = false;
          this.toastrService.success('Success!', 'Saved.');
        },
        error: (err: HttpErrorResponse) => {
          this.toastrService.danger('Error.', `Could not save. ${err.message}`);
        }
      });
  }

  /** The pool is solo mining against a Bitcoin Core node (protocol 2). */
  public isGbt(i: 0 | 1): boolean {
    return this.form?.get(i === 0 ? 'stratumProtocol' : 'fallbackStratumProtocol')?.value === 2;
  }

  /** The translation key of a pool field's label or hint (HOST, HOST_HINT,
   *  PORT, USER, PASSWORD): a node's for solo mining, else Stratum's. */
  public poolLabel(i: 0 | 1, key: string): string {
    return (this.isGbt(i) ? 'SETTINGS.GBT_' : 'SETTINGS.STRATUM_') + key;
  }

  public poolTabHeader(i: 0 | 1) {
    const protoKey = i === 0 ? 'stratumProtocol' : 'fallbackStratumProtocol';
    const proto = this.form?.get(protoKey)?.value;
    const protoLabel = proto === 2 ? ' (GBT)' : proto === 1 ? ' (SV2)' : ' (SV1)';
    // solo mining against a node: no Stratum
    const kind = proto === 2 ? '_POOL' : '_STRATUM_POOL';

    if (this.form?.get("poolMode")?.value == 0) {
      if (i == 0) {
        return this.translate.instant('SETTINGS.PRIMARY' + kind) + protoLabel;
      }
      return this.translate.instant('SETTINGS.FALLBACK' + kind) + protoLabel;
    }
    return `Pool ${i + 1}` + protoLabel;
  }

  public swapPools(): void {
    if (!this.form) return;

    const pairs: [string, string][] = [
      ['stratumURL',              'fallbackStratumURL'],
      ['stratumPort',             'fallbackStratumPort'],
      ['stratumUser',             'fallbackStratumUser'],
      ['stratumPassword',         'fallbackStratumPassword'],
      ['stratumTLS',              'fallbackStratumTLS'],
      ['stratumEnonceSubscribe',  'fallbackStratumEnonceSubscribe'],
      ['stratumProtocol',         'fallbackStratumProtocol'],
      ['sv2AuthorityPubkey',      'fallbackSv2AuthorityPubkey'],
      ['sv2ChannelType',          'fallbackSv2ChannelType'],
      ['sv2RequireAuth',          'fallbackSv2RequireAuth'],
      ['coinbaseVerifyMode',      'fallbackCoinbaseVerifyMode'],
      ['coinbaseMaxFee',          'fallbackCoinbaseMaxFee'],
      ['coinbaseVerifyForce',     'fallbackCoinbaseVerifyForce'],
      ['gbtBlockSize',            'fallbackGbtBlockSize'],
    ];

    const get = (k: string) => this.form.get(k)?.value;
    const set = (k: string, v: any) => this.form.get(k)?.setValue(v, { emitEvent: false });

    for (const [ka, kb] of pairs) {
      const tmp = get(ka);
      set(ka, get(kb));
      set(kb, tmp);
    }
    // the stored passwords are not known here (shown as *****)
    this.swapPasswords = !this.swapPasswords;
  }

  public scanWifi(dialog: TemplateRef<any>): void {
    if (this.wifiScanning) return;
    this.wifiScanning = true;
    this.systemService.scanWifi().subscribe({
      next: (response) => {
        const byStrength: { [ssid: string]: { ssid: string; rssi: number; authmode: number } } = {};
        for (const n of response.networks || []) {
          if (!n.ssid) continue;
          if (!byStrength[n.ssid] || n.rssi > byStrength[n.ssid].rssi) {
            byStrength[n.ssid] = n;
          }
        }
        this.wifiScanResults = Object.values(byStrength).sort((a, b) => b.rssi - a.rssi);
        this.wifiScanning = false;
        this.dialogRef = this.dialogService.open(dialog, { closeOnBackdropClick: true });
      },
      error: () => {
        this.wifiScanning = false;
        this.toastrService.danger(
          this.translate.instant('SETTINGS.WIFI_SCAN_FAILED'),
          this.translate.instant('COMMON.ERROR')
        );
      }
    });
  }

  public selectWifiNetwork(ssid: string): void {
    this.form.patchValue({ ssid });
    this.form.markAsDirty();
    if (this.dialogRef) {
      this.dialogRef.close();
    }
  }

  public wifiSignalStrength(rssi: number): string {
    if (rssi >= -50) return 'excellent';
    if (rssi >= -60) return 'good';
    if (rssi >= -70) return 'fair';
    return 'weak';
  }

}
