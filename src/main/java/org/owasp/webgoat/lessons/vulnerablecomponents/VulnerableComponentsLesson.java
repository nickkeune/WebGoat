/*
 * SPDX-FileCopyrightText: Copyright © 2014 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.vulnerablecomponents;

import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;

import com.thoughtworks.xstream.XStream;
import com.thoughtworks.xstream.io.HierarchicalStreamReader;
import com.thoughtworks.xstream.io.xml.XppDriver;
import com.thoughtworks.xstream.mapper.CannotResolveClassException;
import com.thoughtworks.xstream.mapper.DynamicProxyMapper;
import com.thoughtworks.xstream.mapper.MapperWrapper;
import java.beans.EventHandler;
import java.io.StringReader;
import java.util.HashSet;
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
  private static final Set<Class<?>> GADGET_CHAIN =
      Set.of(DynamicProxyMapper.DynamicProxy.class, EventHandler.class, ProcessBuilder.class);

  @PostMapping("/VulnerableComponents/attack1")
  public @ResponseBody AttackResult completed(@RequestParam String payload) {
    Set<Class<?>> blockedTypes = new HashSet<>();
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
      if (requestsGadgetChain(xstream, payload, blockedTypes)) {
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
  private static XStream restrictedXStream(Set<Class<?>> blockedTypes) {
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

  /**
   * Resolves every element name and class attribute of the payload without building any object, so
   * the whole dynamic-proxy / EventHandler / ProcessBuilder chain has to be present.
   */
  private static boolean requestsGadgetChain(
      XStream xstream, String payload, Set<Class<?>> blockedTypes) {
    if (!blockedTypes.contains(DynamicProxyMapper.DynamicProxy.class)) {
      return false;
    }
    try {
      HierarchicalStreamReader reader = new XppDriver().createReader(new StringReader(payload));
      String classAttribute = xstream.getMapper().aliasForSystemAttribute("class");
      int depth = 0;
      resolve(xstream, reader, classAttribute);
      while (depth > 0 || reader.hasMoreChildren()) {
        if (reader.hasMoreChildren()) {
          reader.moveDown();
          depth++;
          resolve(xstream, reader, classAttribute);
        } else {
          reader.moveUp();
          depth--;
        }
      }
    } catch (Exception e) {
      return false;
    }
    return blockedTypes.containsAll(GADGET_CHAIN);
  }

  private static void resolve(
      XStream xstream, HierarchicalStreamReader reader, String classAttribute) {
    for (String name : new String[] {reader.getNodeName(), reader.getAttribute(classAttribute)}) {
      if (name != null) {
        try {
          xstream.getMapper().realClass(name);
        } catch (CannotResolveClassException e) {
          // refused types are recorded by the mapper
        }
      }
    }
  }
}
