package com.example.authproject;

import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.data.redis.core.StringRedisTemplate;

@SpringBootApplication
public class AuthProjectApplication {

    public static void main(String[] args) {

        SpringApplication.run(AuthProjectApplication.class, args);

    }

    @Bean
    CommandLineRunner testRedis(StringRedisTemplate redis) {
        return args -> {
            redis.opsForValue().set("test:key", "hello redis");
            String v = redis.opsForValue().get("test:key");
            System.out.println("Redis value = " + v);
        };
    }


}
