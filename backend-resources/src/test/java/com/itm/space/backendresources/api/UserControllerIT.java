package com.itm.space.backendresources.api;

import com.itm.space.backendresources.BaseIntegrationTest;
import com.itm.space.backendresources.api.request.UserRequest;
import com.itm.space.backendresources.api.response.UserResponse;
import com.itm.space.backendresources.service.UserService;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;


public class UserControllerIT extends BaseIntegrationTest {

    @MockBean
    private JwtDecoder jwtDecoder;

    @MockBean
    private UserService userService;

    private static Jwt jwtWithRoles(List<String> roles, String sub) {
        return Jwt.withTokenValue("token")
                .header("alg", "none")
                .claim("realm_access", Map.of("roles", roles))
                .subject(sub)
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(120))
                .build();
    }

    @Nested
    class HelloEndpoint {

        @Test
        void hello_withoutToken_returnUnauthorized() throws Exception {
            mvc.perform(get("/api/users/hello"))
                    .andExpect(status().isUnauthorized());
        }

        @Test
        void hello_withToken_withoutModeratorRole_returnForbidden() throws Exception {
            Mockito.when(jwtDecoder.decode("token")).thenReturn(jwtWithRoles(List.of("USER"), "6709i89"));
            mvc.perform(get("/api/users/hello")
                            .header("Authorization", "Bearer token"))
                    .andExpect(status().isForbidden());
        }

        @Test
        void hello_withToken_withModeratorRole_returnOkAndSub() throws Exception {
            Mockito.when(jwtDecoder.decode("token")).thenReturn(jwtWithRoles(List.of("MODERATOR"), "5609po12"));
            mvc.perform(get("/api/users/hello")
                            .header("Authorization", "Bearer token"))
                    .andExpect(status().isOk())
                    .andExpect(content().string("5609po12"));
        }
    }

    @Nested
    class GetUserEndpoint {

        @Test
        void getUser_withoutToken_returnUnauthorized() throws Exception {
            UUID id = UUID.randomUUID();
            mvc.perform(get("/api/users/{id}", id))
                    .andExpect(status().isUnauthorized());
        }

        @Test
        void getUser_withToken_withoutModeratorRole_returnForbidden() throws Exception {
            UUID id = UUID.randomUUID();
            Mockito.when(jwtDecoder.decode("token")).thenReturn(jwtWithRoles(List.of("USER"), "45oi789"));
            mvc.perform(get("/api/users/{id}", id)
                    .header("Authorization", "Bearer token"))
                    .andExpect(status().isForbidden());
        }

        @Test
        void getUser_withToken_withModeratorRole_returnOkAndUser() throws Exception {
            UUID id = UUID.randomUUID();
            Mockito.when(jwtDecoder.decode("token")).thenReturn(jwtWithRoles(List.of("MODERATOR"), "890ku120p"));

            UserResponse response = new UserResponse(
                    "Ivan",
                    "Ivanov",
                    "IvashkaI@mail.ru",
                    List.of("MODERATOR"),
                    List.of("group1", "group2"));

            Mockito.when(userService.getUserById(id)).thenReturn(response);

            mvc.perform(get("/api/users/{id}", id)
                    .header("Authorization", "Bearer token"))
                    .andExpect(status().isOk())
                    .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                    .andExpect(jsonPath("$.firstName").value("Ivan"))
                    .andExpect(jsonPath("$.lastName").value("Ivanov"))
                    .andExpect(jsonPath("$.email").value("IvashkaI@mail.ru"))
                    .andExpect(jsonPath("$.roles[0]").value("MODERATOR"))
                    .andExpect(jsonPath("$.groups[0]").value("group1"))
                    .andExpect(jsonPath("$.groups[1]").value("group2"));

            Mockito.verify(userService).getUserById(id);
        }
    }

    @Nested
    class CreateUserEndpoint {

        UserRequest request = new UserRequest(
                "LarisaDolina99",
                "DollymyDolly@gmail.com",
                "dollyLara.89!00",
                "Larisa",
                "Dolina"
        );

        @Test
        void createUser_withoutToken_returnUnauthorized() throws Exception {
            mvc.perform(requestWithContent(post("/api/users"),request))
                    .andExpect(status().isUnauthorized());

            Mockito.verifyNoInteractions(userService);
        }

        @Test
        void createUser_withToken_withoutModeratorRole_returnForbidden() throws Exception {
            Mockito.when(jwtDecoder.decode("token")).thenReturn(jwtWithRoles(List.of("USER"), "98k99pli16"));
            mvc.perform(requestWithContent(post("/api/users").header("Authorization", "Bearer token"), request))
                    .andExpect(status().isForbidden());

            Mockito.verifyNoInteractions(userService);
        }

        @Test
        void createUser_withToken_withModeratorRole_returnOk() throws Exception {
            Mockito.when(jwtDecoder.decode("token")).thenReturn(jwtWithRoles(List.of("MODERATOR"), "unt601egt"));
            mvc.perform(requestWithContent(post("/api/users").header("Authorization", "Bearer token"), request))
                    .andExpect(status().isOk());

            Mockito.verify(userService).createUser(any(UserRequest.class));
        }
    }
}
