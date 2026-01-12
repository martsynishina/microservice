package com.itm.space.backendresources.api;

import com.itm.space.backendresources.BaseIntegrationTest;
import com.itm.space.backendresources.api.request.UserRequest;
import com.itm.space.backendresources.exception.BackendResourcesException;
import com.itm.space.backendresources.service.UserService;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultHandlers.print;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

public class UserExceptionControllerIT extends BaseIntegrationTest {

    @MockBean
    JwtDecoder jwtDecoder;

    @MockBean
    UserService userService;

    private static Jwt jwtWithRoles(List<String> roles, String sub) {
        return Jwt.withTokenValue("token")
                .header("alg", "none")
                .claim("realm_access", Map.of("roles", roles))
                .subject(sub)
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(120))
                .build();
    }

    @Test
    void createUser_invalidRequest_returnBadRequest() throws Exception {
        Mockito.when(jwtDecoder.decode("token")).thenReturn(jwtWithRoles(List.of("MODERATOR"), "4509jiq46r"));

        UserRequest badRequest = new UserRequest(
                "A",
                "aa.ru",
                "iye",
                " ",
                " "
        );

        mvc.perform(requestWithContent(post("/api/users").header("Authorization", "Bearer token"),badRequest))
                .andDo(print())
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.username").value("Username should be between 2 and 30 characters long"))
                .andExpect(jsonPath("$.email").value("Email should be valid"))
                .andExpect(jsonPath("$.password").value("Password should be greater than 4 characters long"))
                .andExpect(jsonPath("$.firstName").value("must not be blank"))
                .andExpect(jsonPath("$.lastName").value("must not be blank"));

        Mockito.verifyNoInteractions(userService);
    }

    @Test
    void getUser_throwsBackendResourcesException_returnInternalServiceErrorAndMessage() throws Exception {
        UUID id = UUID.randomUUID();
        Mockito.when(userService.getUserById(id)).thenThrow(new BackendResourcesException("KeycloakServerError", HttpStatus.INTERNAL_SERVER_ERROR));
        Mockito.when(jwtDecoder.decode("token")).thenReturn(jwtWithRoles(List.of("MODERATOR"),"780ki8v30"));

        mvc.perform(get("/api/users/{id}", id)
                .header("Authorization", "Bearer token"))
                .andDo(print())
                .andExpect(status().isInternalServerError())
                .andExpect(content().string("KeycloakServerError"));

        Mockito.verify(userService).getUserById(id);
    }

    @Test
    void createUser_throwsBackendResourcesException_returnConflictAndMessage() throws Exception {
        UserRequest request = new UserRequest(
                "Hanna2000",
                "HannaMontana@gmail.com",
                "motanto0910.",
                "Hanna",
                "Montana"
        );
        Mockito.when(jwtDecoder.decode("token")).thenReturn(jwtWithRoles(List.of("MODERATOR"), "879lqw12"));
        Mockito.doThrow(new BackendResourcesException("Keycloak error", HttpStatus.CONFLICT)).when(userService).createUser(Mockito.any(UserRequest.class));

        mvc.perform(requestWithContent(post("/api/users").header("Authorization", "Bearer token"), request))
                .andDo(print())
                .andExpect(status().isConflict())
                .andExpect(content().string("Keycloak error"));
    }
}
