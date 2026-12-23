import { of } from 'rxjs';
import { NbDialogService } from '@nebular/theme';

import { EnsureOtpResult, OtpAuthService } from './otp-auth.service';
import { SystemService } from './system.service';

describe('OtpAuthService', () => {
  const other = 'http://192.168.77.5';
  let service: OtpAuthService;
  let system: jasmine.SpyObj<SystemService>;
  let dialog: jasmine.SpyObj<NbDialogService>;

  const ensure = (uri: string): EnsureOtpResult | undefined => {
    let result: EnsureOtpResult | undefined;
    service.ensureOtp$(uri, 'title', 'hint').subscribe(r => result = r);
    return result;
  };

  beforeEach(() => {
    localStorage.setItem('otpSessionToken', 'session-token');
    localStorage.setItem('otpSessionExpiry', String(Date.now() + 60_000));
    system = jasmine.createSpyObj('SystemService', ['getIdentifyV2']);
    system.getIdentifyV2.and.returnValue(of({ otp: true } as any));
    dialog = jasmine.createSpyObj('NbDialogService', ['open']);
    dialog.open.and.returnValue({ onClose: of({ code: '123456', remember24h: false }) } as any);
    service = new OtpAuthService(system, dialog);
  });

  afterEach(() => {
    localStorage.removeItem('otpSessionToken');
    localStorage.removeItem('otpSessionExpiry');
  });

  it('uses the stored session for this device', () => {
    expect(ensure('')).toEqual({});
    expect(ensure(window.location.origin)).toEqual({});
    expect(dialog.open).not.toHaveBeenCalled();
  });

  it('asks for a code of another miner', () => {
    expect(ensure(other)).toEqual({ totp: '123456' });
    const context: any = dialog.open.calls.mostRecent().args[1]!.context;
    // no "remember": the session would be this device's
    expect(context.rememberCheckBox).toBeFalse();
    expect(context.dialogHint).toContain('192.168.77.5');
  });

  it('asks nothing when the other miner has OTP off', () => {
    system.getIdentifyV2.and.returnValue(of({ otp: false } as any));
    expect(ensure(other)).toEqual({});
    expect(dialog.open).not.toHaveBeenCalled();
  });

  it('knows its own device', () => {
    expect(service.isOwnDevice('')).toBeTrue();
    expect(service.isOwnDevice(window.location.origin)).toBeTrue();
    expect(service.isOwnDevice(other)).toBeFalse();
    expect(service.isOwnDevice('http://undefined:x')).toBeFalse();
  });
});
