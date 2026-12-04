import Vapor

func routes(_ app: Application) throws {
    app.get("hello") { req in "hi" }
    let protected = app.grouped(UserTokenAuthenticator())
    protected.post("orders") { req in "ok" }
}
