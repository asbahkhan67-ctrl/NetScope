import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { HomeSettingsModal } from '../components/HomeSettingsModal';

describe('HomeSettingsModal — Origin Lock Preservation & Phone GPS Sync', () => {
  it('preserves os_wifi / device_gps metadata on Save when coordinates were not manually edited', async () => {
    const onSave = vi.fn().mockResolvedValue(undefined);
    const onClose = vi.fn();

    render(
      <HomeSettingsModal
        open={true}
        home={{
          city: 'Mianwali',
          country: 'Pakistan',
          country_code: 'PK',
          lat: 32.58391,
          lng: 71.53704,
          public_ip: '203.0.113.5',
          auto_detect: false,
          detected_method: 'os_wifi',
          accuracy_m: 35,
          location_source: 'OS Wi-Fi',
        }}
        status={null}
        onClose={onClose}
        onSaveHome={onSave}
        onAutoDetectHome={vi.fn()}
        onDetectDeviceLocation={vi.fn()}
        onRetryFullCapture={vi.fn()}
        onElevateCapture={vi.fn()}
        onTogglePassiveMode={vi.fn()}
        onStartPickOnGlobe={vi.fn()}
      />,
    );

    expect(screen.getByText(/Locked via OS Wi-Fi \(±35 m\)/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Save Origin/i }));

    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    expect(onSave.mock.calls[0][0]).toMatchObject({
      detected_method: 'os_wifi',
      accuracy_m: 35,
      location_source: 'OS Wi-Fi',
    });
  });

  it('starts Live Phone GPS Sync and displays pairing URL + Windows Location Settings button when denied', async () => {
    const onStartPhoneSync = vi.fn().mockResolvedValue({
      active: true,
      mode: 'adb_reverse',
      url: 'http://localhost:8765/phone-gps?token=test123',
      completed: false,
      expires_in_sec: 118,
      message: 'USB Android device detected via ADB reverse!',
    });
    const onDetectDevice = vi.fn().mockResolvedValue({
      precise: false,
      source: 'IPAddress',
      accuracy_m: null,
      os_status: 'denied',
      message: 'Windows Location permission is denied.',
      home: {
        city: 'Mianwali',
        country: 'Pakistan',
        country_code: 'PK',
        lat: 32.5839,
        lng: 71.537,
        public_ip: '',
        auto_detect: false,
      },
    });
    const onOpenWinSettings = vi.fn().mockResolvedValue(undefined);

    render(
      <HomeSettingsModal
        open={true}
        home={{
          city: 'Mianwali',
          country: 'Pakistan',
          country_code: 'PK',
          lat: 32.5839,
          lng: 71.537,
          public_ip: '',
          auto_detect: false,
          detected_method: 'manual',
        }}
        status={{
          platform: 'windows',
          capture_mode: 'standard',
          pcap_driver_present: false,
          scapy_active: false,
          is_admin: false,
          geoip_city_loaded: true,
          geoip_asn_loaded: true,
          trackers_loaded: true,
          tracker_domain_count: 100,
          cables_loaded: true,
          cable_count: 500,
          home: {
            city: 'Mianwali',
            country: 'Pakistan',
            country_code: 'PK',
            lat: 32.5839,
            lng: 71.537,
            public_ip: '',
            auto_detect: false,
          },
          recording_session_id: null,
          recording_started_at: null,
          demo_mode: false,
          lan_skipped_count: 0,
        }}
        onClose={vi.fn()}
        onSaveHome={vi.fn()}
        onAutoDetectHome={vi.fn()}
        onDetectDeviceLocation={onDetectDevice}
        onStartPhoneSync={onStartPhoneSync}
        onOpenOsLocationSettings={onOpenWinSettings}
        onRetryFullCapture={vi.fn()}
        onElevateCapture={vi.fn()}
        onTogglePassiveMode={vi.fn()}
        onStartPickOnGlobe={vi.fn()}
      />,
    );

    fireEvent.click(screen.getByRole('button', { name: /Live Phone Sync/i }));
    await waitFor(() =>
      expect(screen.getByText('http://localhost:8765/phone-gps?token=test123')).toBeInTheDocument(),
    );

    fireEvent.click(screen.getByRole('button', { name: /Detect Exact Device Location/i }));
    await waitFor(() =>
      expect(screen.getByRole('button', { name: /Open Windows Location Settings/i })).toBeInTheDocument(),
    );
    fireEvent.click(screen.getByRole('button', { name: /Open Windows Location Settings/i }));
    expect(onOpenWinSettings).toHaveBeenCalledTimes(1);
  });
});
