import { FormBuilder } from '@angular/forms';
import { of } from 'rxjs';

import { EditComponent } from './edit.component';

describe('EditComponent swapping the pools', () => {
  let component: EditComponent;
  let sent: any;

  beforeEach(() => {
    const system: any = {
      updateSettingsV2: (_uri: string, payload: any) => {
        sent = payload;
        return of(null);
      },
    };
    const none: any = {};
    const fb = new FormBuilder();
    component = new EditComponent(fb, system, none, none, none, none, none, none, none);
    component.form = fb.group({
      stratumURL: ['a'], fallbackStratumURL: ['b'],
      stratumPassword: ['*****'], fallbackStratumPassword: ['*****'],
      gbtBlockSize: [512], fallbackGbtBlockSize: [4000],
    });
  });

  it('asks the device to swap the passwords it does not know', () => {
    component.swapPools();
    component.updateSystem();
    expect(sent.swapPoolPasswords).toBeTrue();
    expect(sent.pools.map((p: any) => [p.url, p.password, p.gbtBlockSize]))
      .toEqual([['b', undefined, 4000], ['a', undefined, 512]]);
  });

  it('takes a typed password along', () => {
    component.form.patchValue({ stratumPassword: 'typed' });
    component.swapPools();
    component.updateSystem();
    expect(sent.swapPoolPasswords).toBeTrue();
    expect(sent.pools.map((p: any) => p.password)).toEqual([undefined, 'typed']);
  });

  it('swaps nothing without a swap or after two', () => {
    component.updateSystem();
    expect(sent.swapPoolPasswords).toBeFalse();
    component.swapPools();
    component.swapPools();
    component.updateSystem();
    expect(sent.swapPoolPasswords).toBeFalse();
    expect(sent.pools[0].url).toBe('a');
  });
});
