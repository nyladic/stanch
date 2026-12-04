import AsyncStorage from '@react-native-async-storage/async-storage';

export async function isPremiumUser() {
  const isPremium = (await AsyncStorage.getItem('isPremium')) === 'true';
  return isPremium;
}
