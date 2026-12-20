import { describe, expect, it } from "vitest";

import { observe, type RawExchange, scan } from "../src";
import { methodsSerialChecks } from "../src/checks/methodsserial";

function ex(p: Partial<RawExchange>): RawExchange {
  return {
    method: "GET",
    url: "https://shop.test/",
    host: "shop.test",
    port: 443,
    tls: true,
    reqHeaders: {},
    reqBody: "",
    status: 200,
    resHeaders: {},
    resBody: "",
    ...p,
  };
}
const ids = (r: RawExchange): string[] =>
  scan(observe(r), methodsSerialChecks).map((f) => f.checkId);

describe("§17 HTTP methods & protocol structure", () => {
  it("method-dangerous-observed", () => {
    expect(ids(ex({ method: "PUT", status: 201 }))).toContain(
      "method-dangerous-observed",
    );
    expect(ids(ex({ method: "GET", status: 200 }))).not.toContain(
      "method-dangerous-observed",
    );
  });
  it("method-trace-enabled", () => {
    expect(ids(ex({ method: "TRACE", status: 200 }))).toContain(
      "method-trace-enabled",
    );
    expect(ids(ex({ method: "TRACE", status: 405 }))).not.toContain(
      "method-trace-enabled",
    );
  });
  it("proto-smuggling-te-cl", () => {
    expect(
      ids(
        ex({
          reqHeaders: {
            "transfer-encoding": ["chunked"],
            "content-length": ["5"],
          },
          reqBody: "hello",
        }),
      ),
    ).toContain("proto-smuggling-te-cl");
    expect(
      ids(ex({ reqHeaders: { "transfer-encoding": ["chunked"] } })),
    ).not.toContain("proto-smuggling-te-cl");
  });
  it("proto-te-obfuscated", () => {
    expect(
      ids(ex({ reqHeaders: { "transfer-encoding": ["xchunked"] } })),
    ).toContain("proto-te-obfuscated");
    expect(
      ids(ex({ reqHeaders: { "transfer-encoding": ["chunked"] } })),
    ).not.toContain("proto-te-obfuscated");
  });
  it("proto-duplicate-content-length", () => {
    expect(ids(ex({ reqHeaders: { "content-length": ["5", "6"] } }))).toContain(
      "proto-duplicate-content-length",
    );
    expect(ids(ex({ reqHeaders: { "content-length": ["5"] } }))).not.toContain(
      "proto-duplicate-content-length",
    );
  });
  it("proto-param-pollution", () => {
    expect(ids(ex({ url: "https://shop.test/?id=1&id=2" }))).toContain(
      "proto-param-pollution",
    );
    expect(ids(ex({ url: "https://shop.test/?id=1&name=x" }))).not.toContain(
      "proto-param-pollution",
    );
  });
  it("method-verb-tampering", () => {
    expect(
      ids(ex({ reqHeaders: { "x-http-method-override": ["DELETE"] } })),
    ).toContain("method-verb-tampering");
    expect(ids(ex({ url: "https://shop.test/?page=2" }))).not.toContain(
      "method-verb-tampering",
    );
  });
  it("proto-host-header-reflected", () => {
    expect(
      ids(
        ex({
          status: 302,
          reqHeaders: {
            host: ["shop.test"],
            "x-forwarded-host": ["evil.test"],
          },
          resHeaders: { location: ["https://evil.test/login"] },
        }),
      ),
    ).toContain("proto-host-header-reflected");
    expect(ids(ex({ reqHeaders: { host: ["shop.test"] } }))).not.toContain(
      "proto-host-header-reflected",
    );
  });
  it("method-verbose-allow", () => {
    expect(
      ids(
        ex({
          resHeaders: { allow: ["GET, POST, PUT, DELETE, PATCH, OPTIONS"] },
        }),
      ),
    ).toContain("method-verbose-allow");
    expect(ids(ex({ resHeaders: { allow: ["GET, POST"] } }))).not.toContain(
      "method-verbose-allow",
    );
  });
});

describe("§19 serialized & dangerous content", () => {
  it("serial-java-object", () => {
    expect(ids(ex({ reqBody: "rO0ABXNyABFqYXZh" }))).toContain(
      "serial-java-object",
    );
    expect(ids(ex({ reqBody: "hello world" }))).not.toContain(
      "serial-java-object",
    );
  });
  it("serial-php-object", () => {
    expect(ids(ex({ reqBody: 'O:8:"stdClass":1:{s:3:"foo";}' }))).toContain(
      "serial-php-object",
    );
    expect(ids(ex({ reqBody: '{"a":1}' }))).not.toContain("serial-php-object");
  });
  it("serial-python-pickle", () => {
    expect(ids(ex({ reqBody: "crafted __reduce__ payload" }))).toContain(
      "serial-python-pickle",
    );
    expect(ids(ex({ reqBody: "nothing here" }))).not.toContain(
      "serial-python-pickle",
    );
  });
  it("serial-dotnet-binaryformatter", () => {
    expect(ids(ex({ reqBody: "data=AAEAAAD/////ABCDEF" }))).toContain(
      "serial-dotnet-binaryformatter",
    );
    expect(ids(ex({ reqBody: "x=1" }))).not.toContain(
      "serial-dotnet-binaryformatter",
    );
  });
  it("serial-ruby-marshal", () => {
    expect(ids(ex({ reqBody: "--- !ruby/object:User {}" }))).toContain(
      "serial-ruby-marshal",
    );
    expect(ids(ex({ reqBody: "--- just: yaml" }))).not.toContain(
      "serial-ruby-marshal",
    );
  });
  it("serial-xml-doctype", () => {
    expect(
      ids(
        ex({
          reqHeaders: { "content-type": ["application/xml"] },
          reqBody:
            '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>',
        }),
      ),
    ).toContain("serial-xml-doctype");
    expect(
      ids(
        ex({
          resHeaders: { "content-type": ["text/html"] },
          resBody: "<!DOCTYPE html><html></html>",
        }),
      ),
    ).not.toContain("serial-xml-doctype");
  });
  it("serial-multipart-polyglot", () => {
    const body =
      '------b\r\nContent-Disposition: form-data; name="f"; filename="a.png"\r\nContent-Type: image/png\r\n\r\n<?php system($_GET[0]); ?>\r\n------b--';
    expect(
      ids(
        ex({
          method: "POST",
          reqHeaders: { "content-type": ["multipart/form-data; boundary=b"] },
          reqBody: body,
        }),
      ),
    ).toContain("serial-multipart-polyglot");
    const clean =
      '------b\r\nContent-Disposition: form-data; name="f"\r\n\r\nhello\r\n------b--';
    expect(
      ids(
        ex({
          method: "POST",
          reqHeaders: { "content-type": ["multipart/form-data; boundary=b"] },
          reqBody: clean,
        }),
      ),
    ).not.toContain("serial-multipart-polyglot");
  });
});

describe("§24b serialized formats", () => {
  it("serial-amf", () => {
    expect(
      ids(ex({ reqHeaders: { "content-type": ["application/x-amf"] } })),
    ).toContain("serial-amf");
    expect(
      ids(ex({ reqHeaders: { "content-type": ["application/json"] } })),
    ).not.toContain("serial-amf");
  });
  it("serial-gwt-rpc", () => {
    expect(ids(ex({ resBody: '//OK[1,["x"],0,7]' }))).toContain(
      "serial-gwt-rpc",
    );
    expect(ids(ex({ resBody: "ordinary response" }))).not.toContain(
      "serial-gwt-rpc",
    );
  });
  it("serial-node-serialize", () => {
    expect(
      ids(ex({ reqBody: '{"x":"_$$ND_FUNC$$_function(){}()"}' })),
    ).toContain("serial-node-serialize");
    expect(ids(ex({ reqBody: '{"x":1}' }))).not.toContain(
      "serial-node-serialize",
    );
  });
});

describe("§24b protocols / content types", () => {
  it("proto-grpc", () => {
    expect(
      ids(
        ex({
          resHeaders: {
            "content-type": ["application/grpc"],
            "grpc-status": ["3"],
            "grpc-message": ["bad argument"],
          },
        }),
      ),
    ).toContain("proto-grpc");
    expect(
      ids(ex({ resHeaders: { "content-type": ["application/json"] } })),
    ).not.toContain("proto-grpc");
  });
  it("proto-odata", () => {
    expect(ids(ex({ resHeaders: { "odata-version": ["4.0"] } }))).toContain(
      "proto-odata",
    );
    expect(
      ids(
        ex({
          url: "https://shop.test/api",
          resHeaders: { "content-type": ["application/json"] },
        }),
      ),
    ).not.toContain("proto-odata");
  });
  it("proto-xml-rpc", () => {
    expect(ids(ex({ url: "https://shop.test/xmlrpc.php" }))).toContain(
      "proto-xml-rpc",
    );
    expect(ids(ex({ url: "https://shop.test/api/v1" }))).not.toContain(
      "proto-xml-rpc",
    );
  });
  it("proto-sse", () => {
    expect(
      ids(ex({ resHeaders: { "content-type": ["text/event-stream"] } })),
    ).toContain("proto-sse");
    expect(
      ids(ex({ resHeaders: { "content-type": ["text/html"] } })),
    ).not.toContain("proto-sse");
  });
  it("proto-protobuf", () => {
    expect(
      ids(ex({ resHeaders: { "content-type": ["application/x-protobuf"] } })),
    ).toContain("proto-protobuf");
    expect(
      ids(ex({ resHeaders: { "content-type": ["application/grpc"] } })),
    ).not.toContain("proto-protobuf");
  });
});
