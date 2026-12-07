// Writes a dynamic interface that exposes every library of a host app except
// the app's own, so a patch holding a new copy of the app's code can use
// whatever the old copy could.
//
//   dart run bin/gen_interface.dart HOST.dill APP_PACKAGE OUT.yaml
import 'dart:io';

import 'package:kernel/binary/ast_from_binary.dart';
import 'package:kernel/kernel.dart';

void main(List<String> args) {
  if (args.length != 3) {
    stderr.writeln('usage: gen_interface HOST.dill APP_PACKAGE OUT.yaml');
    exit(2);
  }
  final component = Component();
  BinaryBuilder(File(args[0]).readAsBytesSync()).readComponent(component);
  final appPrefix = 'package:${args[1]}/';
  final libs = <Library>[];
  for (final lib in component.libraries) {
    final uri = lib.importUri;
    if ('$uri'.startsWith(appPrefix)) continue;
    if (uri.isScheme('dart')) {
      // Private platform libraries cannot be imported by app code.
      if (uri.path.startsWith('_')) continue;
    } else if (!uri.isScheme('package')) {
      continue;
    }
    libs.add(lib);
  }
  libs.sort((a, b) => '${a.importUri}'.compareTo('${b.importUri}'));

  final out = StringBuffer();
  for (final section in const ['callable', 'extendable', 'can-be-overridden', 'can-be-used-as-type']) {
    out.writeln('$section:');
    for (final lib in libs) {
      out.writeln("  - library: '${lib.importUri}'");
    }
  }

  // Dynamic calls are listed class by class. A class that declares or
  // inherits its own noSuchMethod may not be exposed to them, and a
  // library-level entry would pull such classes in.
  bool hasNoSuchMethod(Class? c) {
    if (c == null || c.superclass == null) return false; // Object
    return c.procedures.any((p) => p.name.text == 'noSuchMethod') || hasNoSuchMethod(c.superclass);
  }

  var skipped = 0;
  out.writeln('dynamically-callable:');
  for (final lib in libs) {
    final names = <String>[];
    for (final c in lib.classes) {
      if (c.isAnonymousMixin) continue;
      if (hasNoSuchMethod(c)) {
        skipped++;
        continue;
      }
      names.add("'${c.name}'");
    }
    if (names.isEmpty) continue;
    out.writeln("  - library: '${lib.importUri}'");
    out.writeln('    class: [${names.join(', ')}]');
  }
  File(args[2]).writeAsStringSync(out.toString());
  stdout.writeln('${libs.length} libraries exposed; $skipped classes kept out of dynamic calls');
}
