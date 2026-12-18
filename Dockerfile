FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /build
COPY pom.xml .
COPY src src
RUN --mount=type=cache,target=/root/.m2 mvn -B verify

FROM eclipse-temurin:17-jre
WORKDIR /app
RUN mkdir data && chown 10001:10001 data
COPY --from=build /build/target/software-hsm-1.0.0.jar app.jar
USER 10001:10001
ENTRYPOINT ["java", "-jar", "app.jar"]
