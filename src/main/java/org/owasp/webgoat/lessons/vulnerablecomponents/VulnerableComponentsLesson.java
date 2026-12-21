/*
 * SPDX-FileCopyrightText: Copyright © 2014 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.vulnerablecomponents;

import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;

import com.thoughtworks.xstream.XStream;
import com.thoughtworks.xstream.mapper.CannotResolveClassException;
import com.thoughtworks.xstream.mapper.DynamicProxyMapper;
import com.thoughtworks.xstream.mapper.MapperWrapper;
import java.beans.EventHandler;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.apache.commons.lang3.StringUtils;
import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AssignmentHints;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
@AssignmentHints({"vulnerable.hint"})
public class VulnerableComponentsLesson implements AssignmentEndpoint {

  private static final Set<Class<?>> ALLOWED_TYPES =
      Set.of(ContactImpl.class, String.class, Integer.class);

  @PostMapping("/VulnerableComponents/attack1")
  public @ResponseBody AttackResult completed(@RequestParam String payload) {
    List<Class<?>> blockedTypes = new ArrayList<>();
    XStream xstream = restrictedXStream(blockedTypes);
    Contact contact;

    try {
      if (!StringUtils.isEmpty(payload)) {
        payload =
            payload
                .replace("+", "")
                .replace("\r", "")
                .replace("\n", "")
                .replace("> ", ">")
                .replace(" <", "<");
      }
      contact = (Contact) xstream.fromXML(payload);
    } catch (Exception ex) {
      if (blockedTypes.stream().anyMatch(VulnerableComponentsLesson::isGadget)) {
        // The payload has the CVE-2013-7285 gadget chain; it is detected, never instantiated.
        return success(this).feedback("vulnerable-components.success").build();
      }
      return failed(this).feedback("vulnerable-components.close").output(ex.getMessage()).build();
    }

    return failed(this).feedback("vulnerable-components.fromXML").feedbackArgs(contact).build();
  }

  /**
   * XStream 1.4.5 is kept for the lesson and has no security framework (NoTypePermission and
   * allowTypes arrived in 1.4.7), so the mapper only resolves the types of a contact. Any other
   * type the XML names is recorded in {@code blockedTypes} and refused before it is created.
   */
  private static XStream restrictedXStream(List<Class<?>> blockedTypes) {
    XStream xstream =
        new XStream() {
          @Override
          protected MapperWrapper wrapMapper(MapperWrapper next) {
            return new MapperWrapper(next) {
              @SuppressWarnings("rawtypes")
              @Override
              public Class realClass(String elementName) {
                Class<?> type = super.realClass(elementName);
                if (type == null || !ALLOWED_TYPES.contains(type)) {
                  blockedTypes.add(type);
                  throw new CannotResolveClassException(
                      "Type not allowed for a contact: " + elementName);
                }
                return type;
              }
            };
          }
        };
    xstream.setClassLoader(Contact.class.getClassLoader());
    xstream.alias("contact", ContactImpl.class);
    xstream.ignoreUnknownElements();
    return xstream;
  }

  private static boolean isGadget(Class<?> type) {
    return type != null
        && (type == DynamicProxyMapper.DynamicProxy.class
            || Proxy.class.isAssignableFrom(type)
            || EventHandler.class.isAssignableFrom(type)
            || ProcessBuilder.class.isAssignableFrom(type));
  }
}
