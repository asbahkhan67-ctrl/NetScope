import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { InspectorDrawer } from '../components/InspectorDrawer';
import type { ConnectionFlow, EngineStatus, PrivacyReport, UdpRecentEvent } from '../types/network';

const BASE_STATUS: EngineStatus = {
  platform: 'windows',
  capture_mode: 'standard',
  capture_engine: 'standard',
  pcap_driver_present: false,
  scapy_active: false,
  native_capture_active: false,
  is_admin: false,
  can_elevate: true,
  geoip_city_loaded: true,
  geoip_asn_loaded: true,
  trackers_loaded: true,
  tracker_domain_count: 5000,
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
  udp_sockets_hidden: 9,
};

const EMPTY_PRIVACY: PrivacyReport = {
  overall_score: 95,
  overall_grade: 'A',
  total_flows: 2,
  normal_flows: 1,
  cdn_flows: 1,
  tracker_flows: 0,
  unencrypted_flows: 0,
  apps: [],
  sites: [],
};

function makeFlow(overrides: Partial<ConnectionFlow>): ConnectionFlow {
  return {
    flow_id: 'Edge|TCP|140.82.121.4:443',
    app_name: 'Microsoft Edge',
    app_category: 'Browsers',
    service_name: 'GitHub',
    process_name: 'msedge.exe',
    exe_path: '',
    pid: 1234,
    protocol: 'TCP',
    app_protocol: 'HTTPS',
    local_ip: '',
    local_port: 54000,
    remote_ip: '140.82.121.4',
    remote_port: 443,
    status: 'ESTABLISHED',
    domain: 'github.com',
    cname_chain: [],
    domain_source: 'dns',
    category: 'normal',
    tracker_group: '',
    tracker_owner: '',
    country: 'Germany',
    country_code: 'DE',
    city: 'Frankfurt',
    lat: 50.11,
    lng: 8.68,
    distance_km: 5200,
    asn: 36459,
    org_name: 'GitHub',
    bytes_sent: 10240,
    bytes_recv: 51200,
    bps_out: 250,
    bps_in: 1200,
    packets_sent: 20,
    packets_recv: 40,
    first_seen: 1000,
    last_seen: 1005,
    last_activity_at: 1005,
    is_active: true,
    is_encrypted: true,
    ...overrides,
  };
}

function makeUdpEvent(overrides: Partial<UdpRecentEvent>): UdpRecentEvent {
  const now = Date.now() / 1000;
  return {
    id: 'Riot Client|UDP|162.249.72.1:5000',
    flow_id: 'Riot Client|UDP|162.249.72.1:5000',
    app_name: 'Riot Client',
    app_category: 'Games',
    service_name: 'League of Legends',
    pid: 4410,
    local_port: 51234,
    remote_ip: '162.249.72.1',
    remote_port: 5000,
    app_protocol: 'Game UDP',
    domain: 'me1.riotgames.com',
    category: 'normal',
    city: 'Manama',
    country: 'Bahrain',
    country_code: 'BH',
    lat: 26.22,
    lng: 50.58,
    packets_sent: 120,
    packets_recv: 140,
    bytes_sent: 18000,
    bytes_recv: 42000,
    first_seen: now - 10,
    last_seen: now - 1,
    is_active: true,
    ...overrides,
  };
}

describe('InspectorDrawer — Dedicated UDP Monitor, Freeze Feed & Anti-Flicker', () => {
  it('switches to dedicated UDP Monitor, freezes feed while counting new queued packets, and shows Unlock UDP banner', () => {
    const onProtoChange = vi.fn();
    const onElevate = vi.fn();
    const ev1 = makeUdpEvent({});
    const ev2 = makeUdpEvent({
      id: 'Edge|UDP|142.250.1.1:443',
      flow_id: 'Edge|UDP|142.250.1.1:443',
      app_name: 'Microsoft Edge',
      service_name: 'YouTube',
      remote_ip: '142.250.1.1',
      remote_port: 443,
      domain: 'rr1.googlevideo.com',
      city: 'Karachi',
      country: 'Pakistan',
      country_code: 'PK',
    });

    const props = {
      open: true,
      activeTab: 'flows' as const,
      flows: [],
      visibleFlowCount: 0,
      focusMode: 'all' as const,
      focusHiddenCount: 0,
      protocolFilter: 'UDP' as const,
      tcpCount: 5,
      udpCount: 1,
      udpRecentEvents: [ev1],
      status: BASE_STATUS,
      selectedFlow: null,
      selectedCableRoute: null,
      selectedSatRoute: null,
      groundStations: [],
      routeMode: 'auto' as const,
      activeTrace: null,
      privacy: EMPTY_PRIVACY,
      hiddenApps: new Set<string>(),
      hiddenCategories: new Set<never>(),
      appFilter: '',
      onClose: vi.fn(),
      onTabChange: vi.fn(),
      onSelectFlow: vi.fn(),
      onSelectGroundStation: vi.fn(),
      onRunTraceroute: vi.fn(),
      onClearTrace: vi.fn(),
      onFlyTo: vi.fn(),
      onFilterByApp: vi.fn(),
      onToggleHideApp: vi.fn(),
      onToggleHideCategory: vi.fn(),
      onShowAllHidden: vi.fn(),
      onFocusModeChange: vi.fn(),
      onProtocolFilterChange: onProtoChange,
      onElevateCapture: onElevate,
      onOpenSettings: vi.fn(),
    };

    const { rerender } = render(<InspectorDrawer {...props} />);
    expect(screen.getByTestId('udp-monitor-panel')).toBeInTheDocument();
    expect(screen.getByText(/9 live UDP sockets hidden/i)).toBeInTheDocument();
    expect(screen.getByText('Riot Client')).toBeInTheDocument();

    // Freeze the UDP feed
    fireEvent.click(screen.getByRole('button', { name: /Freeze Feed/i }));
    expect(screen.getByRole('button', { name: /Resume Feed/i })).toBeInTheDocument();

    // Stream a new UDP burst while frozen -> panel MUST stay locked and display +1 new!
    rerender(<InspectorDrawer {...props} udpRecentEvents={[ev1, ev2]} />);
    expect(screen.queryByText('rr1.googlevideo.com')).not.toBeInTheDocument();
    expect(screen.getByText('+1 new')).toBeInTheDocument();

    // Resume feed -> queued burst immediately appears!
    fireEvent.click(screen.getByRole('button', { name: /Resume Feed/i }));
    expect(screen.getByText('rr1.googlevideo.com')).toBeInTheDocument();

    // Click Unlock Live UDP button
    fireEvent.click(screen.getByRole('button', { name: /Unlock Live UDP/i }));
    expect(onElevate).toHaveBeenCalledTimes(1);
  });

  it('displays honest RTT Mismatch badge and Estimated Subsea Corridor label in Inspect tab', () => {
    const mismatchFlow = makeFlow({
      remote_ip: '8.8.8.8',
      domain: 'dns.google',
      city: 'Mountain View',
      country: 'United States',
      country_code: 'US',
      rtt_ms: 158,
      geo_confidence: 'rtt_mismatch',
      geo_note: 'Measured 158ms RTT is faster than optical fiber limit to Mountain View, US (~210ms)',
      trace_verified: false,
      trace_status: 'blocked',
    });

    render(
      <InspectorDrawer
        open={true}
        activeTab="inspect"
        flows={[mismatchFlow]}
        visibleFlowCount={1}
        focusMode="all"
        focusHiddenCount={0}
        protocolFilter="all"
        tcpCount={1}
        udpCount={0}
        udpRecentEvents={[]}
        status={BASE_STATUS}
        selectedFlow={mismatchFlow}
        selectedCableRoute={{
          route_type: 'subsea',
          direct_km: 12000,
          fiber_km: 19500,
          min_fiber_rtt_ms: 195,
          cables: ['SEA-ME-WE 5'],
          landing_stations: ['Karachi, Pakistan'],
          terrestrial_legs: [],
          subsea_coords: [],
          full_path: [],
          hop_anchored: false,
          route_fidelity: 'estimated_cable',
        }}
        selectedSatRoute={null}
        groundStations={[]}
        routeMode="auto"
        activeTrace={null}
        privacy={EMPTY_PRIVACY}
        hiddenApps={new Set()}
        hiddenCategories={new Set()}
        appFilter=""
        onClose={vi.fn()}
        onTabChange={vi.fn()}
        onSelectFlow={vi.fn()}
        onSelectGroundStation={vi.fn()}
        onRunTraceroute={vi.fn()}
        onClearTrace={vi.fn()}
        onFlyTo={vi.fn()}
        onFilterByApp={vi.fn()}
        onToggleHideApp={vi.fn()}
        onToggleHideCategory={vi.fn()}
        onShowAllHidden={vi.fn()}
        onFocusModeChange={vi.fn()}
        onProtocolFilterChange={vi.fn()}
      />,
    );

    expect(screen.getByText('RTT Mismatch')).toBeInTheDocument();
    expect(screen.getByText(/Speed-of-Light RTT Mismatch/i)).toBeInTheDocument();
    expect(screen.getByText(/Estimated Subsea Corridor \(TeleGeography\)/i)).toBeInTheDocument();
    expect(screen.queryByText(/Live Measured Travel Path/i)).not.toBeInTheDocument();
  });
});
