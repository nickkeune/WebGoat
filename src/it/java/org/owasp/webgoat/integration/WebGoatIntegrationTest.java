/*
 * SPDX-FileCopyrightText: Copyright © 2019 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.integration;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;

import io.restassured.http.ContentType;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;


public class WebGoatIntegrationTest extends IntegrationTest {

  @Test
  public void runTests() {
    startLesson("WebGoatIntroduction");

    Map<String, Object> params = new HashMap<>();
    params.put("email", this.getUser() + "@webgoat.org");
      checkAssignment(webGoatUrlConfig.url("WebGoat/mail/send"), params, false);

    String responseBody = readMailbox();

    String uniqueCode = responseBody.replace("%20", " ");
    uniqueCode =
        uniqueCode.substring(
            21 + uniqueCode.lastIndexOf("your unique code is: "),
            uniqueCode.lastIndexOf("your unique code is: ") + (21 + this.getUser().length()));
    params.clear();
    params.put("uniqueCode", uniqueCode);
      checkAssignment(webGoatUrlConfig.url("WebGoat/mail"), params, true);

    checkResults("WebGoatIntroduction");
  }

  @Test
  public void mailCannotBePostedToTheMailbox() {
    String body =
        """
        {"recipient": "%s", "sender": "webgoat@owasp.org", "title": "Injected",
         "contents": "<img src=x onerror=alert('injected-mail')>"}
        """
            .formatted(getUser());

    given()
        .when()
        .relaxedHTTPSValidation()
        .redirects()
        .follow(false)
        .contentType(ContentType.JSON)
        .body(body)
        .post(webGoatUrlConfig.url("mail"))
        .then()
        .statusCode(302);

    given()
        .when()
        .relaxedHTTPSValidation()
        .cookie("JSESSIONID", getWebGoatCookie())
        .contentType(ContentType.JSON)
        .body(body)
        .post(webGoatUrlConfig.url("mail"))
        .then()
        .statusCode(405);

    assertThat(readMailbox()).doesNotContain("injected-mail");
  }
}
