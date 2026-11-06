package com.tienda;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {
    private static final String[] PUBLIC_URLS = {
        "/", "/index", "/fav/**", "/carrito/**", "/consultas/**",
        "/registro/**", "/js/**", "/webjars/**", "/login", "/acceso_denegado"
    };

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(request -> request
            .requestMatchers(PUBLIC_URLS).permitAll()
            .requestMatchers("/facturar/carrito").hasRole("USUARIO")
            .requestMatchers("/producto/listado", "/categoria/listado", "/usuario/listado")
                .hasAnyRole("ADMIN", "VENDEDOR")
            .requestMatchers("/producto/**", "/categoria/**", "/usuario/**").hasRole("ADMIN")
            .anyRequest().authenticated()
        ).formLogin(form -> form
            .loginPage("/login")
            .loginProcessingUrl("/login")
            .defaultSuccessUrl("/", true)
            .failureUrl("/login?error=true")
            .permitAll()
        ).logout(logout -> logout
            .logoutUrl("/logout")
            .logoutSuccessUrl("/login?logout=true")
            .invalidateHttpSession(true)
            .deleteCookies("JSESSIONID")
            .permitAll()
        ).exceptionHandling(exceptions -> exceptions
            .accessDeniedPage("/acceso_denegado")
        ).sessionManagement(session -> session
            .maximumSessions(1)
            .maxSessionsPreventsLogin(false)
        );
        return http.build();
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    // Usuarios de demostracion: reemplazar por autenticacion persistente antes de produccion.
    @Bean
    public UserDetailsService users(PasswordEncoder encoder) {
        return new InMemoryUserDetailsManager(
            User.withUsername("juan").password(encoder.encode("123")).roles("ADMIN").build(),
            User.withUsername("rebeca").password(encoder.encode("456")).roles("VENDEDOR").build(),
            User.withUsername("pedro").password(encoder.encode("789")).roles("USUARIO").build()
        );
    }
}
