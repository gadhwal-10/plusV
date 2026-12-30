import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AppState,
  KeyboardAvoidingView,
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Switch,
  Text,
  TextInput,
  View,
  useColorScheme,
} from 'react-native';
import { SafeAreaProvider, SafeAreaView } from 'react-native-safe-area-context';
import { StatusBar } from 'expo-status-bar';
import * as Clipboard from 'expo-clipboard';
import { CameraView, useCameraPermissions, type BarcodeScanningResult } from 'expo-camera';
import {
  SyncEngine,
  formatBytes,
  type StoredPairingRecord,
  type SyncSettings,
} from '@plusv/core';
import { readClipboardText, writeClipboardText } from './clipboard';
import {
  deleteAllPairedState,
  loadConsentState,
  loadPairingRecord,
  saveConsentState,
  savePairingRecord,
  type StoredConsentState,
} from './secureStore';
import { EncryptedTcpClient, type TcpClientState } from './tcpClient';

interface StatusBanner {
  readonly tone: 'info' | 'success' | 'error';
  readonly text: string;
}

interface ThemeColors {
  readonly bg: string;
  readonly card: string;
  readonly border: string;
  readonly text: string;
  readonly muted: string;
  readonly inputBg: string;
  readonly accent: string;
  readonly accentText: string;
  readonly secondaryBg: string;
  readonly noticeBg: string;
  readonly noticeBorder: string;
  readonly warnBg: string;
  readonly warnBorder: string;
  readonly warnText: string;
  readonly successBg: string;
  readonly successText: string;
  readonly errorBg: string;
  readonly errorText: string;
}

const LIGHT: ThemeColors = {
  bg: '#F4F6F9',
  card: '#FFFFFF',
  border: '#DCE2EA',
  text: '#111827',
  muted: '#5B6678',
  inputBg: '#F9FAFC',
  accent: '#1F5EFF',
  accentText: '#FFFFFF',
  secondaryBg: '#EAEFF6',
  noticeBg: '#EEF4FF',
  noticeBorder: '#C7DAFF',
  warnBg: '#FFF6E0',
  warnBorder: '#F0CF7B',
  warnText: '#6E4E00',
  successBg: '#E9F8EF',
  successText: '#146C3B',
  errorBg: '#FDECEC',
  errorText: '#9B1C1C',
};

const DARK: ThemeColors = {
  bg: '#0E1117',
  card: '#161B24',
  border: '#283140',
  text: '#F3F6FB',
  muted: '#9AA6B8',
  inputBg: '#0F141C',
  accent: '#4C82FF',
  accentText: '#FFFFFF',
  secondaryBg: '#232B38',
  noticeBg: '#16233B',
  noticeBorder: '#2A4370',
  warnBg: '#33270D',
  warnBorder: '#785A16',
  warnText: '#FFD980',
  successBg: '#122A1E',
  successText: '#7BE0A3',
  errorBg: '#321618',
  errorText: '#FCA5A5',
};

function MainScreen(): React.JSX.Element {
  const colorScheme = useColorScheme();
  const colors = colorScheme === 'dark' ? DARK : LIGHT;
  const styles = useMemo(() => createStyles(colors), [colors]);

  const [, requestCameraPermission] = useCameraPermissions();

  const [loadingStore, setLoadingStore] = useState<boolean>(true);
  const [pairingRecord, setPairingRecord] = useState<StoredPairingRecord | null>(null);
  const [consent, setConsent] = useState<StoredConsentState>({
    consentAnswered: false,
    computerToPhone: false,
    phoneToComputer: false,
  });
  const [settingsReady, setSettingsReady] = useState<boolean>(false);

  const [hostInput, setHostInput] = useState<string>('');
  const [pastedQr, setPastedQr] = useState<string>('');
  const [scannerOpen, setScannerOpen] = useState<boolean>(false);
  const [scanHandled, setScanHandled] = useState<boolean>(false);

  const [tcpState, setTcpState] = useState<TcpClientState>('disconnected');
  const [tcpDetail, setTcpDetail] = useState<string>('Not connected.');
  const [banner, setBanner] = useState<StatusBanner | null>(null);

  const clientRef = useRef<EncryptedTcpClient | null>(null);
  const syncEngineRef = useRef<SyncEngine>(new SyncEngine());
  const appStateRef = useRef<string>(AppState.currentState ?? 'active');
  const sendInFlightRef = useRef<boolean>(false);
  const sendAgainRef = useRef<boolean>(false);
  const consentRef = useRef<StoredConsentState>(consent);
  // Holds only the single latest text received while backgrounded (memory only, never persisted).
  const pendingInboundRef = useRef<{ text: string; hash: string; byteLength: number } | null>(null);

  useEffect(() => {
    consentRef.current = consent;
  }, [consent]);

  const flushPendingInbound = useCallback((): void => {
    const pending = pendingInboundRef.current;
    if (pending === null || appStateRef.current !== 'active') {
      return;
    }
    const engine = syncEngineRef.current;
    if (!engine.isSettingsReady() || !engine.isDirectionEnabled('c2p')) {
      pendingInboundRef.current = null;
      return;
    }
    pendingInboundRef.current = null;
    void writeClipboardText(pending.text).then((writeResult) => {
      if (writeResult.ok) {
        engine.recordReceived(pending.hash);
        setBanner({
          tone: 'success',
          text: `Updated phone clipboard (${formatBytes(pending.byteLength)}, encrypted).`,
        });
      }
    });
  }, []);

  const checkAndSendPhoneClipboard = useCallback(async (): Promise<void> => {
    if (sendInFlightRef.current) {
      sendAgainRef.current = true; // Check again when the current send finishes.
      return;
    }
    sendInFlightRef.current = true;

    try {
      do {
        sendAgainRef.current = false;
        const client = clientRef.current;
        const engine = syncEngineRef.current;
        if (
          client === null ||
          !client.isConnected() ||
          appStateRef.current !== 'active' ||
          !engine.isSettingsReady() ||
          !engine.isDirectionEnabled('p2c')
        ) {
          break;
        }

        const result = await readClipboardText();
        if (!result.ok) {
          if (result.reason === 'too_large') {
            setBanner({
              tone: 'error',
              text: `Skipped clipboard item (${formatBytes(result.byteLength)} exceeds 256 KB limit).`,
            });
          }
          continue;
        }
        if (result.kind !== 'text') {
          continue;
        }

        const decision = engine.evaluateOutbound('p2c', result.text, false);
        if (!decision.send) {
          continue;
        }

        const sent = await client.sendClipboardText(result.text);
        if (sent) {
          engine.recordSent(decision.hash);
          setBanner({
            tone: 'success',
            text: `Synced ${formatBytes(decision.byteLength)} to computer (encrypted).`,
          });
        }
      } while (sendAgainRef.current);
    } finally {
      sendInFlightRef.current = false;
    }
  }, []);

  const pushSettingsToDesktop = useCallback(
    async (next: SyncSettings): Promise<void> => {
      const client = clientRef.current;
      const engine = syncEngineRef.current;
      engine.setSettings(next);

      if (client === null || !client.isConnected()) {
        return;
      }

      const acked = await client.sendSettings(next);
      if (acked && client.isConnected()) {
        engine.markSettingsReady();
        setSettingsReady(true);
        if (next.phoneToComputer && appStateRef.current === 'active') {
          void checkAndSendPhoneClipboard();
        }
      }
    },
    [checkAndSendPhoneClipboard],
  );

  useEffect(() => {
    const engine = syncEngineRef.current;
    const client = new EncryptedTcpClient({
      onStateChange: (nextState, detail) => {
        setTcpState(nextState);
        setTcpDetail(detail);

        if (nextState === 'connected') {
          // On every reconnect, wait until desktop has received current switch settings.
          engine.resetSession();
          pendingInboundRef.current = null;
          setSettingsReady(false);
          const current = consentRef.current;
          const activeSettings: SyncSettings = current.consentAnswered
            ? {
                computerToPhone: current.computerToPhone,
                phoneToComputer: current.phoneToComputer,
              }
            : { computerToPhone: false, phoneToComputer: false };
          void pushSettingsToDesktop(activeSettings);
        } else {
          engine.resetSession();
          pendingInboundRef.current = null;
          setSettingsReady(false);
        }
      },
      onPaired: (record) => {
        const freshConsent: StoredConsentState = {
          consentAnswered: false,
          computerToPhone: false,
          phoneToComputer: false,
        };
        engine.resetAll();
        consentRef.current = freshConsent;
        setConsent(freshConsent);
        setPairingRecord(record);
        setHostInput(record.host);
        setPastedQr('');
        setScannerOpen(false);
        void savePairingRecord(record);
        void saveConsentState(freshConsent);
        setBanner({
          tone: 'info',
          text: `Paired! Verify code ${record.confirmationCode} matches your computer, then choose sync permission.`,
        });
      },
      onTextReceived: (text, byteLength) => {
        const engine = syncEngineRef.current;
        const inForeground = appStateRef.current === 'active';
        const decision = engine.evaluateInbound('c2p', text, inForeground);
        if (!decision.accept) {
          // If received while backgrounded (and C->P is on), keep only the latest in memory
          // and write it immediately when the user opens plusV.
          if (decision.reason === 'background') {
            const fgDecision = engine.evaluateInbound('c2p', text, true);
            if (fgDecision.accept) {
              pendingInboundRef.current = { text, hash: fgDecision.hash, byteLength };
            }
          }
          return;
        }
        pendingInboundRef.current = null;
        void writeClipboardText(text).then((writeResult) => {
          if (writeResult.ok) {
            engine.recordReceived(decision.hash);
            setBanner({
              tone: 'success',
              text: `Updated phone clipboard (${formatBytes(byteLength)}, encrypted).`,
            });
          }
        });
      },
    });
    clientRef.current = client;

    void Promise.all([loadPairingRecord(), loadConsentState()]).then(([saved, savedConsent]) => {
      consentRef.current = savedConsent;
      setConsent(savedConsent);
      engine.setSettings({
        computerToPhone: savedConsent.consentAnswered ? savedConsent.computerToPhone : false,
        phoneToComputer: savedConsent.consentAnswered ? savedConsent.phoneToComputer : false,
      });

      if (saved !== null) {
        setPairingRecord(saved);
        setHostInput(saved.host);
        client.connect(saved);
      }
      setLoadingStore(false);
    });

    const appStateSub = AppState.addEventListener('change', (nextAppState) => {
      const wasActive = appStateRef.current === 'active';
      appStateRef.current = nextAppState;
      if (!wasActive && nextAppState === 'active') {
        if (pendingInboundRef.current !== null) {
          flushPendingInbound();
        } else {
          void checkAndSendPhoneClipboard();
        }
      }
    });

    const clipboardSub = Clipboard.addClipboardListener(() => {
      if (appStateRef.current === 'active') {
        void checkAndSendPhoneClipboard();
      }
    });

    return () => {
      appStateSub.remove();
      clipboardSub.remove();
      client.disconnect();
      clientRef.current = null;
    };
  }, [checkAndSendPhoneClipboard, flushPendingInbound, pushSettingsToDesktop]);

  const applyConsent = useCallback(
    async (next: StoredConsentState, notice: string): Promise<void> => {
      if (!next.computerToPhone) {
        pendingInboundRef.current = null;
      }
      consentRef.current = next;
      setConsent(next);
      await saveConsentState(next);
      await pushSettingsToDesktop({
        computerToPhone: next.computerToPhone,
        phoneToComputer: next.phoneToComputer,
      });
      setBanner({ tone: 'info', text: notice });
    },
    [pushSettingsToDesktop],
  );

  const handleConsentChoice = useCallback(
    (allow: boolean): void => {
      void applyConsent(
        {
          consentAnswered: true,
          computerToPhone: allow,
          phoneToComputer: allow,
        },
        allow ? 'Sync enabled for both directions.' : 'Sync kept off. Turn on a switch anytime.',
      );
    },
    [applyConsent],
  );

  const handleToggleC2P = useCallback(
    (enabled: boolean): void => {
      const next: StoredConsentState = {
        ...consent,
        consentAnswered: true,
        computerToPhone: enabled,
      };
      void applyConsent(
        next,
        enabled ? 'Computer to phone enabled.' : 'Computer to phone turned off.',
      );
    },
    [applyConsent, consent],
  );

  const handleToggleP2C = useCallback(
    (enabled: boolean): void => {
      const next: StoredConsentState = {
        ...consent,
        consentAnswered: true,
        phoneToComputer: enabled,
      };
      void applyConsent(
        next,
        enabled ? 'Phone to computer enabled.' : 'Phone to computer turned off.',
      );
    },
    [applyConsent, consent],
  );

  const startPairingFromRaw = useCallback(
    (raw: string): void => {
      const client = clientRef.current;
      if (client === null) {
        return;
      }
      const res = client.pairWithQr(raw, hostInput.trim() || undefined);
      if (!res.ok) {
        setBanner({ tone: 'error', text: res.error });
      } else {
        setBanner({ tone: 'info', text: 'Authenticating with computer...' });
      }
    },
    [hostInput],
  );

  const handleOpenScanner = useCallback(async (): Promise<void> => {
    const permission = await requestCameraPermission();
    if (!permission.granted) {
      setBanner({
        tone: 'error',
        text: 'Camera permission denied. You can still paste the QR JSON below (e.g., on an emulator).',
      });
      return;
    }
    setScanHandled(false);
    setScannerOpen(true);
  }, [requestCameraPermission]);

  const handleBarcodeScanned = useCallback(
    (result: BarcodeScanningResult): void => {
      if (scanHandled) {
        return;
      }
      setScanHandled(true);
      setScannerOpen(false);
      startPairingFromRaw(result.data);
    },
    [scanHandled, startPairingFromRaw],
  );

  const handleToggleConnect = useCallback((): void => {
    const client = clientRef.current;
    if (client === null || pairingRecord === null) {
      return;
    }
    if (tcpState !== 'disconnected') {
      client.disconnect();
      return;
    }
    const nextHost = hostInput.trim() || pairingRecord.host;
    client.connect(pairingRecord, nextHost);
    if (nextHost !== pairingRecord.host) {
      const updated: StoredPairingRecord = { ...pairingRecord, host: nextHost };
      setPairingRecord(updated);
      void savePairingRecord(updated);
    }
  }, [hostInput, pairingRecord, tcpState]);

  const handleUnpair = useCallback(async (): Promise<void> => {
    const client = clientRef.current;
    if (client !== null && client.isConnected()) {
      await client.sendUnpair();
    }
    client?.disconnect();
    syncEngineRef.current.resetAll();
    pendingInboundRef.current = null;
    await deleteAllPairedState();
    const fresh: StoredConsentState = {
      consentAnswered: false,
      computerToPhone: false,
      phoneToComputer: false,
    };
    consentRef.current = fresh;
    setConsent(fresh);
    setPairingRecord(null);
    setSettingsReady(false);
    setHostInput('');
    setBanner({ tone: 'info', text: 'Unpaired. Keys and consent deleted.' });
  }, []);

  const bothOff = !consent.computerToPhone && !consent.phoneToComputer;

  const statusPillLabel =
    tcpState === 'connected'
      ? settingsReady
        ? 'Encrypted'
        : 'Syncing settings...'
      : tcpState === 'pairing'
        ? 'Pairing...'
        : tcpState === 'connecting'
          ? 'Connecting...'
          : tcpState === 'reconnecting'
            ? 'Reconnecting'
            : 'Disconnected';

  return (
    <SafeAreaView style={styles.safeArea} edges={['top', 'bottom']}>
      <StatusBar style={colorScheme === 'dark' ? 'light' : 'dark'} />
      <KeyboardAvoidingView
        style={styles.flex}
        behavior={Platform.OS === 'ios' ? 'padding' : undefined}
      >
        <ScrollView contentContainerStyle={styles.container} keyboardShouldPersistTaps="handled">
          <View style={styles.header}>
            <Text style={styles.title}>plusV</Text>
            <Text style={styles.subtitle}>Local encrypted clipboard sync</Text>
          </View>

          {banner !== null ? (
            <View
              style={[
                styles.statusBanner,
                banner.tone === 'success'
                  ? styles.statusSuccess
                  : banner.tone === 'error'
                    ? styles.statusError
                    : styles.statusInfo,
              ]}
            >
              <Text
                style={[
                  styles.statusText,
                  banner.tone === 'success'
                    ? styles.statusSuccessText
                    : banner.tone === 'error'
                      ? styles.statusErrorText
                      : styles.statusInfoText,
                ]}
              >
                {banner.text}
              </Text>
            </View>
          ) : null}

          {loadingStore ? (
            <View style={styles.card}>
              <Text style={styles.helperText}>Loading secure key store...</Text>
            </View>
          ) : pairingRecord === null ? (
            <View style={styles.card}>
              <Text style={styles.cardTitle}>Pair with your computer</Text>
              <Text style={styles.helperText}>
                Open plusV on your Mac or Windows computer and generate a pairing QR code
                (expires in 2 minutes).
              </Text>

              {scannerOpen ? (
                <View style={styles.cameraWrap}>
                  <CameraView
                    style={styles.camera}
                    facing="back"
                    barcodeScannerSettings={{ barcodeTypes: ['qr'] }}
                    onBarcodeScanned={handleBarcodeScanned}
                  />
                  <Pressable style={styles.secondaryButton} onPress={() => setScannerOpen(false)}>
                    <Text style={styles.secondaryButtonText}>Cancel camera</Text>
                  </Pressable>
                </View>
              ) : (
                <Pressable
                  style={({ pressed }) => [styles.primaryButton, pressed && styles.buttonPressed]}
                  onPress={() => {
                    void handleOpenScanner();
                  }}
                >
                  <Text style={styles.primaryButtonText}>Scan QR code</Text>
                </Pressable>
              )}

              <View style={styles.divider} />

              <Text style={styles.label}>Or paste QR data (for Android emulator)</Text>
              <TextInput
                style={styles.inputSmall}
                value={pastedQr}
                onChangeText={setPastedQr}
                placeholder='{"v":1,"pk":"...","secret":"...","host":"10.0.2.2","port":45873,"exp":...}'
                placeholderTextColor={colors.muted}
                multiline
                autoCapitalize="none"
                autoCorrect={false}
              />
              <Text style={styles.label}>Optional IP override</Text>
              <TextInput
                style={styles.singleInput}
                value={hostInput}
                onChangeText={setHostInput}
                placeholder="10.0.2.2 or LAN IP"
                placeholderTextColor={colors.muted}
                autoCapitalize="none"
                autoCorrect={false}
              />
              <Pressable
                style={({ pressed }) => [
                  styles.secondaryButton,
                  pastedQr.trim().length === 0 && styles.buttonDisabled,
                  pressed && styles.buttonPressed,
                ]}
                onPress={() => startPairingFromRaw(pastedQr)}
                disabled={pastedQr.trim().length === 0}
              >
                <Text style={styles.secondaryButtonText}>Pair with pasted QR data</Text>
              </Pressable>
            </View>
          ) : !consent.consentAnswered ? (
            <View style={styles.card}>
              <Text style={styles.cardTitle}>Allow clipboard sync?</Text>
              <View style={styles.codeBox}>
                <Text style={styles.label}>Verify this code matches your computer</Text>
                <Text style={styles.codeValue}>{pairingRecord.confirmationCode}</Text>
              </View>
              <Text style={styles.noticeBody}>
                Do you want plusV to sync clipboard text automatically with this computer?
                Copied passwords and OTPs can be synced while sync is on. You can turn
                either direction off at any time.
              </Text>
              <View style={styles.buttonRow}>
                <Pressable
                  style={({ pressed }) => [styles.primaryButton, pressed && styles.buttonPressed]}
                  onPress={() => handleConsentChoice(true)}
                >
                  <Text style={styles.primaryButtonText}>Allow sync</Text>
                </Pressable>
                <Pressable
                  style={({ pressed }) => [
                    styles.secondaryButton,
                    pressed && styles.buttonPressed,
                  ]}
                  onPress={() => handleConsentChoice(false)}
                >
                  <Text style={styles.secondaryButtonText}>Keep off</Text>
                </Pressable>
              </View>
              <Pressable
                style={({ pressed }) => [styles.dangerButton, pressed && styles.buttonPressed]}
                onPress={() => {
                  void handleUnpair();
                }}
              >
                <Text style={styles.dangerButtonText}>Cancel &amp; unpair</Text>
              </Pressable>
            </View>
          ) : (
            <>
              <View style={styles.card}>
                <View style={styles.cardHeader}>
                  <Text style={styles.cardTitle}>Sync controls</Text>
                  <View
                    style={[
                      styles.pill,
                      tcpState === 'connected' && settingsReady
                        ? styles.pillOk
                        : tcpState === 'disconnected'
                          ? styles.pillNeutral
                          : styles.pillInfo,
                    ]}
                  >
                    <Text
                      style={[
                        styles.pillText,
                        tcpState === 'connected' && settingsReady
                          ? styles.statusSuccessText
                          : tcpState === 'disconnected'
                            ? styles.mutedText
                            : styles.statusInfoText,
                      ]}
                    >
                      {statusPillLabel}
                    </Text>
                  </View>
                </View>

                <View style={styles.switchRow}>
                  <View style={styles.switchTextCol}>
                    <Text style={styles.switchTitle}>Computer to phone</Text>
                    <Text style={styles.helperText}>
                      Updates this phone&apos;s clipboard while plusV is open.
                    </Text>
                  </View>
                  <Switch
                    value={consent.computerToPhone}
                    onValueChange={handleToggleC2P}
                    trackColor={{ false: colors.secondaryBg, true: colors.accent }}
                    thumbColor="#FFFFFF"
                  />
                </View>

                <View style={styles.divider} />

                <View style={styles.switchRow}>
                  <View style={styles.switchTextCol}>
                    <Text style={styles.switchTitle}>Phone to computer</Text>
                    <Text style={styles.helperText}>
                      Sends changed clipboard text automatically while plusV is in front.
                    </Text>
                  </View>
                  <Switch
                    value={consent.phoneToComputer}
                    onValueChange={handleToggleP2C}
                    trackColor={{ false: colors.secondaryBg, true: colors.accent }}
                    thumbColor="#FFFFFF"
                  />
                </View>

                {bothOff ? (
                  <View style={styles.warnCard}>
                    <Text style={styles.warnText}>
                      Both switches are off — no clipboard text is sent or received.
                    </Text>
                  </View>
                ) : null}
              </View>

              <View style={styles.card}>
                <Text style={styles.cardTitle}>Paired computer</Text>
                <View style={styles.codeBox}>
                  <Text style={styles.label}>Confirmation code</Text>
                  <Text style={styles.codeValue}>{pairingRecord.confirmationCode}</Text>
                </View>

                <Text style={styles.label}>Host IP (update manually if address changes)</Text>
                <TextInput
                  style={styles.singleInput}
                  value={hostInput}
                  onChangeText={setHostInput}
                  placeholder={pairingRecord.host}
                  placeholderTextColor={colors.muted}
                  autoCapitalize="none"
                  autoCorrect={false}
                  editable={tcpState === 'disconnected'}
                />
                <Text style={styles.helperText}>{tcpDetail}</Text>
                {tcpState === 'reconnecting' ? (
                  <Text style={styles.helperText}>
                    Tip: verify both devices share the same Wi-Fi, allow TCP port 45873 in
                    your computer&apos;s firewall, or disconnect to update Host IP.
                  </Text>
                ) : null}

                <View style={styles.buttonRow}>
                  <Pressable
                    style={({ pressed }) => [
                      styles.flex,
                      tcpState === 'disconnected' ? styles.primaryButton : styles.secondaryButton,
                      pressed && styles.buttonPressed,
                    ]}
                    onPress={handleToggleConnect}
                  >
                    <Text
                      style={
                        tcpState === 'disconnected'
                          ? styles.primaryButtonText
                          : styles.secondaryButtonText
                      }
                    >
                      {tcpState === 'disconnected' ? 'Connect' : 'Disconnect'}
                    </Text>
                  </Pressable>

                  <Pressable
                    style={({ pressed }) => [styles.dangerButton, pressed && styles.buttonPressed]}
                    onPress={() => {
                      void handleUnpair();
                    }}
                  >
                    <Text style={styles.dangerButtonText}>Unpair</Text>
                  </Pressable>
                </View>
              </View>
            </>
          )}

          <View style={styles.noticeCard}>
            <Text style={styles.noticeTitle}>Foreground &amp; privacy limits</Text>
            <Text style={styles.noticeBody}>
              Android does not let ordinary apps read the clipboard in the background, and
              plusV does not try to work around that. There is no SMS or notification-reading
              permission; a copied OTP syncs like any other text while sync is on. On Android,
              expo-clipboard does not expose password-manager concealed flags when reading.
              No clipboard text is logged or saved to disk.
            </Text>
          </View>
        </ScrollView>
      </KeyboardAvoidingView>
    </SafeAreaView>
  );
}

export default function App(): React.JSX.Element {
  return (
    <SafeAreaProvider>
      <MainScreen />
    </SafeAreaProvider>
  );
}

function createStyles(colors: ThemeColors) {
  return StyleSheet.create({
    flex: { flex: 1 },
    safeArea: { flex: 1, backgroundColor: colors.bg },
    container: { padding: 20, gap: 14 },
    header: { gap: 4 },
    title: { fontSize: 30, fontWeight: '700', color: colors.text, letterSpacing: -0.5 },
    subtitle: { fontSize: 13.5, color: colors.muted },
    noticeCard: {
      backgroundColor: colors.noticeBg,
      borderColor: colors.noticeBorder,
      borderWidth: 1,
      borderRadius: 12,
      padding: 12,
      gap: 4,
    },
    noticeTitle: { fontSize: 13.5, fontWeight: '600', color: colors.text },
    noticeBody: { fontSize: 12.5, lineHeight: 18, color: colors.muted },
    warnCard: {
      backgroundColor: colors.warnBg,
      borderColor: colors.warnBorder,
      borderWidth: 1,
      borderRadius: 10,
      padding: 10,
    },
    warnText: { fontSize: 12.5, fontWeight: '500', color: colors.warnText },
    divider: { height: 1, backgroundColor: colors.border, marginVertical: 2 },
    card: {
      backgroundColor: colors.card,
      borderColor: colors.border,
      borderWidth: 1,
      borderRadius: 14,
      padding: 15,
      gap: 10,
    },
    cardHeader: {
      flexDirection: 'row',
      justifyContent: 'space-between',
      alignItems: 'center',
      gap: 8,
    },
    cardTitle: { fontSize: 15.5, fontWeight: '600', color: colors.text },
    switchRow: {
      flexDirection: 'row',
      alignItems: 'center',
      justifyContent: 'space-between',
      gap: 12,
    },
    switchTextCol: { flex: 1, gap: 2 },
    switchTitle: { fontSize: 14.5, fontWeight: '600', color: colors.text },
    pill: { borderRadius: 999, paddingHorizontal: 10, paddingVertical: 3 },
    pillOk: { backgroundColor: colors.successBg },
    pillInfo: { backgroundColor: colors.noticeBg },
    pillNeutral: { backgroundColor: colors.secondaryBg },
    pillText: { fontSize: 12, fontWeight: '600' },
    mutedText: { color: colors.muted },
    codeBox: {
      backgroundColor: colors.noticeBg,
      borderColor: colors.noticeBorder,
      borderWidth: 1,
      borderRadius: 10,
      padding: 12,
      alignItems: 'center',
      gap: 4,
    },
    codeValue: {
      fontSize: 28,
      fontWeight: '700',
      letterSpacing: 3,
      color: colors.text,
      fontVariant: ['tabular-nums'],
    },
    cameraWrap: { gap: 8 },
    camera: { width: '100%', height: 240, borderRadius: 12, overflow: 'hidden' },
    label: { fontSize: 12, fontWeight: '500', color: colors.muted },
    singleInput: {
      backgroundColor: colors.inputBg,
      borderColor: colors.border,
      borderWidth: 1,
      borderRadius: 10,
      paddingHorizontal: 12,
      paddingVertical: 9,
      fontSize: 14,
      color: colors.text,
    },
    helperText: { fontSize: 12, lineHeight: 17, color: colors.muted },
    statusBanner: { borderRadius: 10, paddingHorizontal: 14, paddingVertical: 10, borderWidth: 1 },
    statusSuccess: { backgroundColor: colors.successBg, borderColor: colors.successBg },
    statusError: { backgroundColor: colors.errorBg, borderColor: colors.errorBg },
    statusInfo: { backgroundColor: colors.noticeBg, borderColor: colors.noticeBorder },
    statusText: { fontSize: 13, fontWeight: '500' },
    statusSuccessText: { color: colors.successText },
    statusErrorText: { color: colors.errorText },
    statusInfoText: { color: colors.text },
    inputSmall: {
      minHeight: 72,
      maxHeight: 140,
      backgroundColor: colors.inputBg,
      borderColor: colors.border,
      borderWidth: 1,
      borderRadius: 10,
      padding: 10,
      fontSize: 12.5,
      color: colors.text,
    },
    buttonRow: { flexDirection: 'row', gap: 8 },
    primaryButton: {
      flex: 1,
      backgroundColor: colors.accent,
      paddingVertical: 11,
      paddingHorizontal: 14,
      borderRadius: 10,
      alignItems: 'center',
      justifyContent: 'center',
    },
    primaryButtonText: { color: colors.accentText, fontSize: 14, fontWeight: '600' },
    secondaryButton: {
      backgroundColor: colors.secondaryBg,
      paddingVertical: 11,
      paddingHorizontal: 14,
      borderRadius: 10,
      alignItems: 'center',
      justifyContent: 'center',
    },
    secondaryButtonText: { color: colors.text, fontSize: 14, fontWeight: '500' },
    dangerButton: {
      backgroundColor: colors.errorBg,
      paddingVertical: 11,
      paddingHorizontal: 14,
      borderRadius: 10,
      alignItems: 'center',
      justifyContent: 'center',
    },
    dangerButtonText: { color: colors.errorText, fontSize: 14, fontWeight: '600' },
    buttonDisabled: { opacity: 0.5 },
    buttonPressed: { opacity: 0.85 },
  });
}