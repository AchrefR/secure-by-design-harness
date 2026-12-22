package com.example.security;

// Fichier GENERE par `python -m harness compile`. Ne pas modifier à la main.
// Exige dans le projet cible : spring-boot-starter-test, spring-security-test,
// spring-boot-starter-actuator.

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.actuate.audit.AuditEventRepository;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class SecurityAssertionsTest {

    @Autowired MockMvc mockMvc;
    @Autowired AuditEventRepository auditEvents;

    // STRIDE: Spoofing | frontière internet -> dmz | flux f1
    @Test
    void f1_ep0_requiresAuthentication() throws Exception {
        mockMvc.perform(get("/api/orders")).andExpect(status().isUnauthorized());
    }

    // STRIDE: Denial of service | frontière internet -> dmz | flux f1
    @Test
    void f1_ep0_isRateLimited() throws Exception {
        boolean throttled = false;
        for (int i = 0; i < 200 && !throttled; i++) {
            int s = mockMvc.perform(get("/api/orders").with(jwt()))
                    .andReturn().getResponse().getStatus();
            throttled = (s == 429);
        }
        assertTrue(throttled, "/api/orders : aucune limitation de débit (HTTP 429 jamais reçu)");
    }

    // STRIDE: Repudiation | frontière internet -> dmz | flux f1
    @Test
    void f1_ep0_isAudited() throws Exception {
        mockMvc.perform(get("/api/orders").with(jwt()));
        assertFalse(auditEvents.find((String) null, (Instant) null, (String) null).isEmpty(),
                "/api/orders : aucun événement d'audit enregistré");
    }

    // STRIDE: Spoofing | frontière internet -> dmz | flux f1
    @Test
    void f1_ep1_requiresAuthentication() throws Exception {
        mockMvc.perform(get("/api/orders/1")).andExpect(status().isUnauthorized());
    }

    // STRIDE: Denial of service | frontière internet -> dmz | flux f1
    @Test
    void f1_ep1_isRateLimited() throws Exception {
        boolean throttled = false;
        for (int i = 0; i < 200 && !throttled; i++) {
            int s = mockMvc.perform(get("/api/orders/1").with(jwt()))
                    .andReturn().getResponse().getStatus();
            throttled = (s == 429);
        }
        assertTrue(throttled, "/api/orders/1 : aucune limitation de débit (HTTP 429 jamais reçu)");
    }

    // STRIDE: Repudiation | frontière internet -> dmz | flux f1
    @Test
    void f1_ep1_isAudited() throws Exception {
        mockMvc.perform(get("/api/orders/1").with(jwt()));
        assertFalse(auditEvents.find((String) null, (Instant) null, (String) null).isEmpty(),
                "/api/orders/1 : aucun événement d'audit enregistré");
    }
}
