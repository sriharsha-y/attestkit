// EXAMPLE ONLY. Registers this device with the AttestKit example server, then signs a request.
// Run the server from examples/server-node and point the URL field at it.
import React, { useState } from 'react';
import { Button, Platform, SafeAreaView, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';
import AttestKit from '@attestkit/react-native';

const ALIAS = 'attestkit-device-key';

export default function App() {
  const [server, setServer] = useState(Platform.OS === 'android' ? 'http://10.0.2.2:8080' : 'http://localhost:8080');
  const [userId, setUserId] = useState('demo-user');
  const [keyId, setKeyId] = useState<string | null>(null); // keep it in secure storage in a real app
  const [log, setLog] = useState('');

  const append = (line: string) => setLog((l) => `${line}\n${l}`);

  async function post(path: string, body: object = {}) {
    const res = await fetch(`${server}${path}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    const json = await res.json();
    append(`${path} -> ${res.status} ${JSON.stringify(json)}`);
    return json;
  }

  async function run(action: () => Promise<void>) {
    try {
      await action();
    } catch (e) {
      const err = e as { code?: string; message?: string };
      append(`Error ${err.code ?? ''}: ${err.message ?? String(e)}`);
    }
  }

  const register = () =>
    run(async () => {
      const c = await post('/v1/challenge');
      if (Platform.OS === 'android') {
        const certificateChain = await AttestKit.android.generateAttestedKey(ALIAS, c.challenge);
        await post('/v1/android/register', { userId, challengeId: c.challengeId, certificateChain });
      } else if (await AttestKit.ios.isAppAttestSupported()) {
        const id = await AttestKit.ios.generateKey();
        setKeyId(id);
        const attestation = await AttestKit.ios.attestKey(id, c.challenge);
        await post('/v1/ios/register', { userId, challengeId: c.challengeId, keyId: id, attestation });
      } else {
        append('App Attest is not supported here (Simulator?)');
      }
    });

  const sign = () =>
    run(async () => {
      const body = JSON.stringify({ payee: 'X', amount: 100, at: new Date().toISOString() });
      const c = await post('/v1/challenge');
      if (Platform.OS === 'android') {
        const signature = await AttestKit.android.signRequest(ALIAS, body, c.challenge);
        await post('/v1/android/verify', { userId, challengeId: c.challengeId, body, signature });
      } else if (keyId) {
        const assertion = await AttestKit.ios.generateAssertion(keyId, body, c.challenge);
        await post('/v1/ios/verify', { userId, challengeId: c.challengeId, body, assertion });
      } else {
        append('Register first');
      }
    });

  return (
    <SafeAreaView style={styles.root}>
      <Text style={styles.title}>AttestKit example</Text>
      <TextInput style={styles.input} value={server} onChangeText={setServer} autoCapitalize="none" placeholder="Example server URL" />
      <TextInput style={styles.input} value={userId} onChangeText={setUserId} autoCapitalize="none" placeholder="User ID" />
      <View style={styles.buttons}>
        <Button title="1. Register this device" onPress={register} />
        <Button title="2. Sign a request" onPress={sign} />
      </View>
      <ScrollView style={styles.log}>
        <Text selectable>{log}</Text>
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1, padding: 16 },
  title: { fontSize: 22, fontWeight: '600', marginBottom: 12 },
  input: { borderWidth: 1, borderColor: '#999', borderRadius: 6, padding: 10, marginBottom: 8 },
  buttons: { gap: 8, marginVertical: 8 },
  log: { flex: 1, marginTop: 8 },
});
