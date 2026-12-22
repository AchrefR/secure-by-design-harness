import re

HEADER = """package com.example.security;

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
"""

TEST_AUTH = """
    // STRIDE: Spoofing | frontière @@BOUNDARY@@ | flux @@FLOW@@
    @Test
    void @@NAME@@_requiresAuthentication() throws Exception {
        mockMvc.perform(get("@@PATH@@")).andExpect(status().isUnauthorized());
    }
"""

TEST_RATE = """
    // STRIDE: Denial of service | frontière @@BOUNDARY@@ | flux @@FLOW@@
    @Test
    void @@NAME@@_isRateLimited() throws Exception {
        boolean throttled = false;
        for (int i = 0; i < 200 && !throttled; i++) {
            int s = mockMvc.perform(get("@@PATH@@").with(jwt()))
                    .andReturn().getResponse().getStatus();
            throttled = (s == 429);
        }
        assertTrue(throttled, "@@PATH@@ : aucune limitation de débit (HTTP 429 jamais reçu)");
    }
"""

TEST_AUDIT = """
    // STRIDE: Repudiation | frontière @@BOUNDARY@@ | flux @@FLOW@@
    @Test
    void @@NAME@@_isAudited() throws Exception {
        mockMvc.perform(get("@@PATH@@").with(jwt()));
        assertFalse(auditEvents.find((String) null, (Instant) null, (String) null).isEmpty(),
                "@@PATH@@ : aucun événement d'audit enregistré");
    }
"""


def _sample_path(path: str) -> str:
    # /api/orders/{id} -> /api/orders/1
    return re.sub(r"\{[^}]+\}", "1", path)


def generate_spring(arch) -> str:
    parts = [HEADER]
    for f in arch.flows:
        if not f.crosses_boundary:
            continue
        for i, path in enumerate(f.endpoints):
            values = {
                "@@BOUNDARY@@": f"{f.source_zone} -> {f.target_zone}",
                "@@FLOW@@": f.id,
                "@@NAME@@": f"{f.id}_ep{i}",
                "@@PATH@@": _sample_path(path),
            }
            for template in (TEST_AUTH, TEST_RATE, TEST_AUDIT):
                block = template
                for key, val in values.items():
                    block = block.replace(key, val)
                parts.append(block)
    parts.append("}\n")
    return "".join(parts)