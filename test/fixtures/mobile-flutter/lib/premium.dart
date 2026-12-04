bool canExport(User user) {
  if (user.isPremium) {
    return true;
  }
  return false;
}
