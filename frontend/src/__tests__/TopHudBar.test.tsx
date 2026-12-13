import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { TopHudBar } from '../components/TopHudBar';

describe('TopHudBar — Global TCP/UDP Protocol Filter & VPN Indicator', () => {
  it('renders TCP/UDP protocol filter counts, triggers filter changes, shows WARP badge, and resets cleanly', () => {
    const onProto = vi.fn();
    const onSearch = vi.fn();
    const onCategory = vi.fn();

    render(
      <TopHudBar
        connected={true}
        home={{
          city: 'Mianwali',
          country: 'Pakistan',
          country_code: 'PK',
          lat: 32.58,
          lng: 71.54,
          public_ip: '',
          auto_detect: false,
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
          vpn_active: true,
          cf_warp_status: 'on',
          home: {
            city: 'Mianwali',
            country: 'Pakistan',
            country_code: 'PK',
            lat: 32.58,
            lng: 71.54,
            public_ip: '',
            auto_detect: false,
          },
          recording_session_id: null,
          recording_started_at: null,
          demo_mode: false,
          lan_skipped_count: 0,
        }}
        privacy={{
          overall_score: 90,
          overall_grade: 'A',
          total_flows: 12,
          normal_flows: 10,
          cdn_flows: 2,
          tracker_flows: 0,
          unencrypted_flows: 0,
          apps: [],
          sites: [],
        }}
        bandwidth={{ bps_in: 4096, bps_out: 1024 }}
        bwHistory={[]}
        isReplayMode={false}
        totalFlows={12}
        visibleFlows={12}
        focusMode="all"
        focusHiddenCount={0}
        trackerCount={0}
        appCount={4}
        searchQuery=""
        protocolFilter="TCP"
        tcpCount={9}
        udpCount={3}
        categoryFilter="all"
        appFilter=""
        countryFilter=""
        availableApps={[]}
        availableCountries={[]}
        drawerOpen={true}
        onFocusModeChange={vi.fn()}
        onSearchChange={onSearch}
        onProtocolFilterChange={onProto}
        onCategoryChange={onCategory}
        onAppFilterChange={vi.fn()}
        onCountryFilterChange={vi.fn()}
        onToggleDrawer={vi.fn()}
        onOpenPrivacy={vi.fn()}
        onToggleDemo={vi.fn()}
        onOpenSettings={vi.fn()}
      />,
    );

    expect(screen.getByText('WARP')).toBeInTheDocument();
    const udpBtn = screen.getByRole('button', { name: /UDP\s*3/i });
    fireEvent.click(udpBtn);
    expect(onProto).toHaveBeenCalledWith('UDP');

    // Reset button visible because protocolFilter='TCP' != 'all'
    fireEvent.click(screen.getByRole('button', { name: /Reset/i }));
    expect(onProto).toHaveBeenCalledWith('all');
  });
});
