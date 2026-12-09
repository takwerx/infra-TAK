"""ops #1877: a boot on TAK Server 5.9 or newer must not call Java 25 the wrong JVM."""
import pathlib

SEQ = (pathlib.Path(__file__).resolve().parent.parent / 'scripts' / 'guarddog' / 'tak-boot-sequencer.sh').read_text()


def test_java_25_is_not_called_wrong_for_tak_59():
    """A 5.9 boot said "NON-17 JVM ... enrollments WILL fail": Java 25 is what 5.9 needs (ops #1877)."""
    a = SEQ.index("*'version \"25.'*")
    seg = SEQ[a:a + 1100]
    assert '5.9*' in seg and 'runs on Java 25' in seg
    assert 'NON-17 JVM' in seg           # an old TAK on Java 25 still gets the warning
