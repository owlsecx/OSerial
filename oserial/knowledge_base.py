from __future__ import annotations

from typing import Dict, List, Tuple

# ═══════════════════════════════════════════════════════════════
# Knowledge base — gadget chains & dangerous names
# ═══════════════════════════════════════════════════════════════


# Java: class-name fragment → (gadget family / ysoserial payload, severity)
JAVA_GADGETS: List[Tuple[str, str, str]] = [
    ("org.apache.commons.collections.functors.InvokerTransformer",    "CommonsCollections1/5/6/7", "critical"),
    ("org.apache.commons.collections.functors.ChainedTransformer",    "CommonsCollections1/3/5/6/7", "critical"),
    ("org.apache.commons.collections.functors.ConstantTransformer",   "CommonsCollections*", "high"),
    ("org.apache.commons.collections.functors.InstantiateTransformer", "CommonsCollections3", "critical"),
    ("org.apache.commons.collections.map.LazyMap",                   "CommonsCollections1/5/6", "high"),
    ("org.apache.commons.collections.keyvalue.TiedMapEntry",         "CommonsCollections5/6", "high"),
    ("org.apache.commons.collections4.functors.InvokerTransformer",   "CommonsCollections2/4", "critical"),
    ("org.apache.commons.collections4.comparators.TransformingComparator", "CommonsCollections2/4", "critical"),
    ("org.apache.commons.beanutils.BeanComparator",                  "CommonsBeanutils1", "critical"),
    ("com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl",   "TemplatesImpl bytecode loader", "critical"),
    ("org.apache.xalan.xsltc.trax.TemplatesImpl",                    "TemplatesImpl bytecode loader", "critical"),
    ("sun.reflect.annotation.AnnotationInvocationHandler",          "CC1 / Jdk7u21 proxy trigger", "high"),
    ("javax.management.BadAttributeValueExpException",              "CC5 toString trigger", "high"),
    ("org.springframework.core.SerializableTypeWrapper",            "Spring1/Spring2", "critical"),
    ("org.springframework.aop.framework.JdkDynamicAopProxy",        "Spring2", "critical"),
    ("com.sun.syndication.feed.impl.ObjectBean",                    "ROME", "critical"),
    ("com.rometools.rome.feed.impl.ObjectBean",                     "ROME (new pkg)", "critical"),
    ("org.codehaus.groovy.runtime.ConvertedClosure",                "Groovy1", "critical"),
    ("org.codehaus.groovy.runtime.MethodClosure",                   "Groovy1", "critical"),
    ("org.hibernate.engine.spi.TypedValue",                         "Hibernate1/2", "critical"),
    ("com.mchange.v2.c3p0.impl.PoolBackedDataSourceBase",           "C3P0", "critical"),
    ("org.apache.commons.fileupload.disk.DiskFileItem",             "FileUpload1 (file write)", "critical"),
    ("bsh.XThis",                                                   "BeanShell1", "critical"),
    ("org.mozilla.javascript.NativeJavaObject",                     "MozillaRhino1/2", "critical"),
    ("sun.rmi.server.UnicastRef",                                   "JRMPClient", "high"),
    ("java.net.URL",                                                "URLDNS (blind DNS probe)", "medium"),
    ("javax.naming.Reference",                                      "JNDI reference", "high"),
    ("org.aspectj.weaver.tools.cache.SimpleCache$StoreableCachingMap", "AspectJWeaver (file write)", "critical"),
]

JAVA_DANGEROUS_STRINGS: List[Tuple[str, str]] = [
    ("java.lang.Runtime", "Runtime reference (exec)"),
    ("getRuntime", "Runtime.getRuntime method name"),
    ("java.lang.ProcessBuilder", "ProcessBuilder reference"),
    ("ysoserial", "ysoserial marker string"),
    ("Pwner", "ysoserial default class prefix (ysoserial.Pwner)"),
    ("_bytecodes", "TemplatesImpl _bytecodes field"),
    ("ldap://", "JNDI LDAP URL"),
    ("rmi://", "JNDI RMI URL"),
]

PY_DANGEROUS_MODULES: Dict[str, str] = {
    "os": "critical", "posix": "critical", "nt": "critical", "subprocess": "critical",
    "builtins": "high", "__builtin__": "high", "sys": "high", "commands": "critical",
    "pty": "critical", "socket": "high", "shutil": "high", "importlib": "critical",
    "runpy": "critical", "code": "critical", "ctypes": "critical", "pickle": "high",
    "_pickle": "high", "marshal": "high", "types": "high", "operator": "medium",
    "timeit": "critical", "multiprocessing": "high", "dill": "high", "tempfile": "low",
}

PY_DANGEROUS_CALLS = {
    "system", "popen", "spawn", "execv", "execve", "execl", "check_output", "check_call",
    "call", "run", "Popen", "getoutput", "eval", "exec", "compile", "__import__", "open",
    "getattr", "import_module", "run_path", "loads", "load", "attrgetter", "methodcaller",
    "remove", "rmtree", "timeit", "partial",
}

PY_BENIGN_GLOBALS = {
    ("collections", "OrderedDict"), ("collections", "defaultdict"), ("collections", "deque"),
    ("datetime", "datetime"), ("datetime", "date"), ("datetime", "timedelta"),
    ("decimal", "Decimal"), ("builtins", "set"), ("builtins", "frozenset"),
    ("builtins", "bytearray"), ("builtins", "complex"), ("builtins", "object"),
    ("copy_reg", "_reconstructor"), ("copyreg", "_reconstructor"),
    ("uuid", "UUID"), ("numpy.core.multiarray", "_reconstruct"), ("numpy", "ndarray"),
    ("_codecs", "encode"), ("pathlib", "PosixPath"), ("pathlib", "PurePosixPath"),
    ("datetime", "time"), ("datetime", "timezone"), ("collections", "Counter"),
    ("fractions", "Fraction"), ("copy_reg", "__newobj__"), ("copyreg", "__newobj__"),
    ("numpy", "dtype"), ("numpy.core.multiarray", "scalar"), ("numpy._core.multiarray", "_reconstruct"),
    ("numpy._core.multiarray", "scalar"), ("array", "array"), ("array", "_array_reconstructor"),
    ("types", "SimpleNamespace"),
}

PY_BENIGN_BUILTINS = {
    "set", "frozenset", "bytearray", "bytes", "str", "int", "float", "complex", "bool", "object",
    "list", "dict", "tuple", "range", "xrange", "slice", "Exception", "ValueError", "TypeError", "KeyError",
    "RuntimeError", "OSError",
}

PHP_MAGIC = ["__wakeup", "__destruct", "__toString", "__call", "__get", "__set",
             "__unserialize", "__invoke", "__isset", "__unset", "__callStatic"]

# PHP gadget class (substring, lower-case) → phpggc family
PHP_GADGETS: List[Tuple[str, str, str]] = [
    ("monolog\\handler\\syslogudphandler", "Monolog/RCE1-2", "critical"),
    ("monolog\\handler\\bufferhandler", "Monolog/RCE*", "critical"),
    ("illuminate\\broadcasting\\pendingbroadcast", "Laravel/RCE1-10", "critical"),
    ("illuminate\\events\\dispatcher", "Laravel/RCE*", "high"),
    ("guzzlehttp\\cookie\\filecookiejar", "Guzzle/FW1 (file write)", "critical"),
    ("guzzlehttp\\psr7\\fnstream", "Guzzle/INFO1 / RCE", "critical"),
    ("symfony\\component\\cache\\adapter", "Symfony/RCE*", "critical"),
    ("symfony\\component\\process\\process", "Symfony/RCE*", "critical"),
    ("swift_bytestream_temporaryfilebytestream", "SwiftMailer/FW*", "critical"),
    ("zend\\log\\logger", "ZendFramework/RCE*", "critical"),
    ("laminas\\log\\logger", "Laminas/*", "critical"),
    ("yii\\db\\batchqueryresult", "Yii/RCE1", "critical"),
    ("think\\process\\pipes\\windows", "ThinkPHP/RCE*", "critical"),
    ("requests_utility_filterediterator", "WordPress/RCE1 (Requests)", "critical"),
    ("splfileobject", "SplFileObject (file read)", "high"),
    ("simplexmlelement", "SimpleXMLElement (XXE)", "high"),
]

PHP_DANGEROUS_STRINGS = ["system", "exec", "shell_exec", "passthru", "assert", "eval",
                         "popen", "proc_open", "call_user_func", "file_put_contents", "<?php"]

DOTNET_GADGETS: List[Tuple[str, str, str]] = [
    ("System.Windows.Data.ObjectDataProvider", "ObjectDataProvider", "critical"),
    ("System.Windows.Markup.XamlReader", "XamlReader.Parse", "critical"),
    ("System.DelegateSerializationHolder", "TypeConfuseDelegate", "critical"),
    ("System.Collections.Generic.ComparisonComparer", "TypeConfuseDelegate", "critical"),
    ("System.Security.Principal.WindowsIdentity", "WindowsIdentity", "critical"),
    ("System.Security.Claims.ClaimsIdentity", "ClaimsIdentity", "critical"),
    ("Microsoft.VisualStudio.Text.Formatting.TextFormattingRunProperties", "TextFormattingRunProperties", "critical"),
    ("System.Management.Automation.PSObject", "PSObject (PowerShell)", "critical"),
    ("System.Workflow.ComponentModel.Serialization.ActivitySurrogateSelector", "ActivitySurrogateSelector", "critical"),
    ("System.Web.Security.RolePrincipal", "RolePrincipal", "critical"),
    ("System.Data.DataSet", "DataSet", "high"),
    ("System.Configuration.Install.AssemblyInstaller", "AssemblyInstaller", "critical"),
    ("System.Diagnostics.Process", "Process.Start", "critical"),
    ("System.Diagnostics.ProcessStartInfo", "Process.Start", "critical"),
    ("System.Web.UI.ObjectStateFormatter", "ObjectStateFormatter nesting", "high"),
    ("System.Web.UI.LosFormatter", "LosFormatter nesting", "high"),
]

RUBY_GADGETS: List[Tuple[str, str, str]] = [
    ("Gem::Requirement", "Universal RubyGems chain (2.x–3.x)", "critical"),
    ("Gem::DependencyList", "RubyGems chain", "critical"),
    ("Gem::Source::SpecificFile", "RubyGems chain", "critical"),
    ("Gem::StubSpecification", "RubyGems chain (Kernel#open)", "critical"),
    ("Gem::RequestSet", "RubyGems 3.x chain", "critical"),
    ("Gem::Source::Git", "RubyGems 3.x chain (git exec)", "critical"),
    ("Net::BufferedIO", "Net::* chain", "high"),
    ("Net::WriteAdapter", "Net::WriteAdapter (method dispatch)", "critical"),
    ("ERB", "ERB template (src eval)", "critical"),
    ("ActiveSupport::Deprecation::DeprecatedInstanceVariableProxy", "Rails ERB chain", "critical"),
    ("ActiveRecord::Associations::Association", "Rails chain", "high"),
    ("Logger", "Logger (file write)", "medium"),
    ("Kernel", "Kernel reference", "high"),
]

YAML_TAG_RULES: List[Tuple[str, str, str, str]] = [
    (r"!!python/object/apply:", "python", "critical", "PyYAML apply tag — calls arbitrary callable"),
    (r"!!python/object/new:", "python", "critical", "PyYAML new tag — instantiates arbitrary class"),
    (r"!!python/object:", "python", "high", "PyYAML object tag — arbitrary class instance"),
    (r"!!python/name:", "python", "high", "PyYAML name tag — imports arbitrary attribute"),
    (r"!ruby/object:", "ruby", "critical", "Psych object tag — arbitrary Ruby object"),
    (r"!ruby/hash:", "ruby", "high", "Psych hash subclass tag"),
    (r"!ruby/marshalable:", "ruby", "critical", "Psych marshalable tag"),
    (r"!!javax\.script\.ScriptEngineManager", "java", "critical", "SnakeYAML ScriptEngineManager chain"),
    (r"!!java\.net\.URLClassLoader", "java", "critical", "SnakeYAML URLClassLoader"),
    (r"!!com\.sun\.rowset\.JdbcRowSetImpl", "java", "critical", "SnakeYAML JNDI via JdbcRowSetImpl"),
    (r"!!java\.lang\.ProcessBuilder", "java", "critical", "SnakeYAML ProcessBuilder"),
    (r"!!(?:[a-z][\w]*\.){2,}[A-Z]\w+", "java", "medium", "SnakeYAML global tag for arbitrary Java class"),
    (r"!!js/function", "node", "critical", "js-yaml function tag (unsafe schema)"),
]

JSON_POLY_RULES: List[Tuple[str, str, str, str]] = [
    (r'"@type"\s*:\s*"([^"]+)"', "java", "high", "Fastjson / Jackson polymorphic @type"),
    (r'"@class"\s*:\s*"([^"]+)"', "java", "high", "Jackson default typing @class"),
    (r'"\$type"\s*:\s*"([^"]+)"', "dotnet", "high", "Json.NET TypeNameHandling $type"),
    (r'"py/object"\s*:\s*"([^"]+)"', "python", "high", "jsonpickle py/object"),
    (r'"py/reduce"\s*:', "python", "critical", "jsonpickle py/reduce (callable invocation)"),
    (r'"py/function"\s*:\s*"([^"]+)"', "python", "critical", "jsonpickle py/function"),
    (r'"_\$\$ND_FUNC\$_', "node", "critical", "node-serialize function marker"),
]

JSON_POLY_DANGEROUS = [
    "JdbcRowSetImpl", "TemplatesImpl", "ObjectDataProvider", "Process",
    "AssemblyInstaller", "subprocess", "os.system", "builtins.eval", "URLClassLoader",
]
