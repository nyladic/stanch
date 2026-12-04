fn load_secret() -> String {
    std::env::var("API_SECRET").unwrap()
}
