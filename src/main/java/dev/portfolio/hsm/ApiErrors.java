package dev.portfolio.hsm;

import org.springframework.http.HttpStatus;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.NoSuchElementException;

@RestControllerAdvice
class ApiErrors {
    record Error(String error) {}

    @ExceptionHandler({IllegalArgumentException.class, HttpMessageNotReadableException.class})
    @ResponseStatus(HttpStatus.BAD_REQUEST)
    Error invalid() {
        return new Error("Invalid request");
    }

    @ExceptionHandler(NoSuchElementException.class)
    @ResponseStatus(HttpStatus.NOT_FOUND)
    Error missing() {
        return new Error("Key not found");
    }

    @ExceptionHandler(KeyService.Conflict.class)
    @ResponseStatus(HttpStatus.CONFLICT)
    Error conflict() {
        return new Error("Key state conflict");
    }

    @ExceptionHandler({GeneralSecurityException.class, IOException.class})
    @ResponseStatus(HttpStatus.INTERNAL_SERVER_ERROR)
    Error failure() {
        return new Error("Operation failed");
    }
}
