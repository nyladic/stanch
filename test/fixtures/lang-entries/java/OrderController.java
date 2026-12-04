import org.springframework.web.bind.annotation.*;
import org.springframework.security.access.prepost.PreAuthorize;

@RestController
public class OrderController {
    @GetMapping("/catalog")
    public String catalog() { return "x"; }

    @PreAuthorize("hasRole('ADMIN')")
    @DeleteMapping("/orders/{id}")
    public void remove(@PathVariable String id) {}
}
