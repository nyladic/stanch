import * as SecureStore from 'expo-secure-store';

export async function saveRefresh(token: string) {
  await SecureStore.setItemAsync('refresh_token', token);
}
