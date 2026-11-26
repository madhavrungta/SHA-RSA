package edu.signtrust;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.http.MediaType;

@SpringBootTest
@AutoConfigureMockMvc
class CryptoControllerTest {
    @Autowired MockMvc mvc;

    @Test void sessionKeyCanSignAndVerifyButIsNotAvailableInAnotherSession() throws Exception {
        MvcResult generated = mvc.perform(post("/api/rsa/generate").contentType(MediaType.APPLICATION_JSON).content("{\"bits\":2048}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.publicKey").exists()).andReturn();
        MockHttpSession session = (MockHttpSession) generated.getRequest().getSession(false);
        assertNotNull(session);
        String payload = "{\"message\":\"session message\"}";
        MvcResult signed = mvc.perform(post("/api/sign").session(session).contentType(MediaType.APPLICATION_JSON).content(payload))
                .andExpect(status().isOk()).andExpect(jsonPath("$.algorithm").value("SHA256withRSA")).andReturn();
        String signature = com.jayway.jsonpath.JsonPath.read(signed.getResponse().getContentAsString(), "$.signature");
        String verify = "{\"message\":\"session message\",\"signature\":\"" + signature + "\",\"publicKey\":null}";
        mvc.perform(post("/api/verify").session(session).contentType(MediaType.APPLICATION_JSON).content(verify))
                .andExpect(status().isOk()).andExpect(jsonPath("$.valid").value(true));
        mvc.perform(post("/api/sign").contentType(MediaType.APPLICATION_JSON).content(payload))
                .andExpect(status().isConflict());
    }

    @Test void fileEndpointComparesContentsWithoutSavingFiles() throws Exception {
        var first = new MockMultipartFile("first", "one.txt", "text/plain", "identical".getBytes());
        var second = new MockMultipartFile("second", "two.txt", "text/plain", "identical".getBytes());
        mvc.perform(multipart("/api/hash/file").file(first).file(second))
                .andExpect(status().isOk()).andExpect(jsonPath("$.sameContent").value(true))
                .andExpect(jsonPath("$.firstHash").value(org.hamcrest.Matchers.matchesPattern("[0-9a-f]{64}")))
                .andExpect(jsonPath("$.secondHash").value(org.hamcrest.Matchers.matchesPattern("[0-9a-f]{64}")));
    }

    @Test void fileEndpointDetectsChangedFileContent() throws Exception {
        var first = new MockMultipartFile("first", "one.txt", "text/plain", "original".getBytes());
        var second = new MockMultipartFile("second", "two.txt", "text/plain", "modified".getBytes());
        mvc.perform(multipart("/api/hash/file").file(first).file(second))
                .andExpect(status().isOk()).andExpect(jsonPath("$.sameContent").value(false))
                .andExpect(jsonPath("$.firstHash").value(org.hamcrest.Matchers.matchesPattern("[0-9a-f]{64}")));
    }

    @Test void privateKeyRequiresExplicitConfirmationAndIsNotCached() throws Exception {
        MvcResult generated = mvc.perform(post("/api/rsa/generate").contentType(MediaType.APPLICATION_JSON).content("{\"bits\":2048}"))
                .andExpect(status().isOk()).andReturn();
        MockHttpSession session = (MockHttpSession) generated.getRequest().getSession(false);
        mvc.perform(post("/api/rsa/private-key").session(session).contentType(MediaType.APPLICATION_JSON).content("{\"confirm\":false}"))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/api/rsa/private-key").session(session).contentType(MediaType.APPLICATION_JSON).content("{\"confirm\":true}"))
                .andExpect(status().isOk()).andExpect(header().string("Cache-Control", org.hamcrest.Matchers.containsString("no-store")))
                .andExpect(jsonPath("$.format").value("PKCS#8"))
                .andExpect(jsonPath("$.privateKey").isNotEmpty());
    }
}
