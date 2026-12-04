import io.ktor.server.routing.*
import io.ktor.server.auth.*

fun Route.api() {
    get("/public") { call.respondText("ok") }
    authenticate("jwt") {
        post("/private") { call.respondText("ok") }
    }
}
