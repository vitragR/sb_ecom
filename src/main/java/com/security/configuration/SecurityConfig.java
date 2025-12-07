package com.security.configuration;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.provisioning.JdbcUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;

import javax.sql.DataSource;

import static org.springframework.security.config.Customizer.withDefaults;

@Configuration //this class provides configuration to application context
@EnableWebSecurity //tells spring boot to enable web security in application and
// gives us liberty to use our own customized security class and logic
@EnableMethodSecurity//this will enable role based security
public class SecurityConfig {

    @Autowired
    DataSource dataSource;

    @Bean
    SecurityFilterChain defaultSecurityFilterChain(HttpSecurity http) throws Exception {
      /*1.*/  http.authorizeHttpRequests((requests) ->
                requests.requestMatchers("/h2-console/**").permitAll()
                        .anyRequest().authenticated());
      /*2.*/  http.sessionManagement((session)->session.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
      /*3.*/  //http.formLogin(withDefaults());
      /*4.*/  http.httpBasic(withDefaults());
      //this is to enable frame of h2 in frontend
      http.headers(header->
              header.frameOptions(HeadersConfigurer.FrameOptionsConfig::sameOrigin));

      http.csrf(AbstractHttpConfigurer::disable); // to avoid logging page for h2

      /*5.*/  return http.build();

      //requests.requestMatchers("/h2-console/**").permitAll() -> allowing this pattern without spring security
    }
    /*
     * line 1->any request that comes must be authenticated
     * line 2->makes our API stateless
     * line 3->used for form based auth
     * line 4->used for basic auth and specifies that spring security should use basic http auth with default creds
     * line 5->returning the http security object(type->SecurityFilterChain)
     * */

    //In-Memory Authentication
    @Bean
    public UserDetailsService userDetailsService(){

        /*UserDetails user1 = User.withUsername("user1")
                .password("{noop}pass1")
                .roles("USER")
                .build();
*/

        UserDetails user1 = User.withUsername("user1")
                .password(passwordEncoder().encode("pass1"))
                .roles("USER")
                .build();


        UserDetails admin = User.withUsername("admin")
                .password(passwordEncoder().encode("adminPass"))
                .roles("ADMIN")
                .build();

        //to save the users details to DB
        JdbcUserDetailsManager userDetailsManager = new JdbcUserDetailsManager(dataSource);
        userDetailsManager.createUser(user1);
        userDetailsManager.createUser(admin);

       //return new InMemoryUserDetailsManager(user1,admin);
            return userDetailsManager;
        //{noop} is used so as pass should be passed as plain text that pass is not in encode form noop tells us

    }

    @Bean
    public PasswordEncoder passwordEncoder()
    {
        return new BCryptPasswordEncoder();
    }


}
