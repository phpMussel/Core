<?php
/**
 * This file is a part of the phpMussel\Core package.
 * Homepage: https://phpmussel.github.io/
 *
 * PHPMUSSEL COPYRIGHT 2013 AND BEYOND BY THE PHPMUSSEL TEAM.
 */

/**
 * If this file remains intact after deploying the package to production,
 * preventing it from running outside of Composer may be useful as a means of
 * preventing potential attackers from hammering it and needlessly wasting
 * cycles at the server.
 */
if (!isset($_SERVER['COMPOSER_BINARY'])) {
    die;
}

// Suppress unexpected errors from output and exit early as a failure when encountered.
set_error_handler(function ($errno, $errstr, $errfile, $errline) {
    echo 'Error triggered: ' . $errstr . PHP_EOL;
    exit(1);
});

// Need this to find the package's own files (since it isn't installing itself).
spl_autoload_register(function ($Class) {
    $Class = explode('\\', $Class, 3);
    $Count = count($Class);
    if ($Count !== 3 || $Class[0] !== 'phpMussel' || $Class[1] !== 'Core') {
        return;
    }
    $Class = str_replace(['/', '\\'], DIRECTORY_SEPARATOR, $Class[2]);
    $Try = __DIR__ . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . $Class . '.php';
    if (is_readable($Try)) {
        require $Try;
    }
});

$Autoloader = __DIR__ . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR . 'autoload.php';
if (!is_readable($Autoloader)) {
    echo 'Autoloader is not readable.' . PHP_EOL;
    exit(2);
}
require $Autoloader;

// Path to all tests data.
$TestsPath = __DIR__ . DIRECTORY_SEPARATOR . '.tests' . DIRECTORY_SEPARATOR;

// Fetch the signatures needed for testing the scanner.
$ZipObj = new \ZipArchive();
if ($ZipObj->open($TestsPath . 'signatures.zip') === true) {
    $SigPath = $TestsPath . 'signatures';
    $ZipObj->extractTo($SigPath . DIRECTORY_SEPARATOR);
    $ZipObj->close();
    unset($ZipObj);
} else {
    echo 'Problem encountered trying to open signatures.zip.' . PHP_EOL;
    exit(3);
}

$Samples = $TestsPath . 'samples';

$Config = $TestsPath . 'phpmussel.yml';
if (!is_readable($Config) || !is_readable($Samples) || !is_readable($SigPath)) {
    echo 'Configuration, samples, or signatures are not readable.' . PHP_EOL;
    exit(4);
}

$Loader = new \phpMussel\Core\Loader($Config, '', '', $SigPath);
$Scanner = new \phpMussel\Core\Scanner($Loader);

// Expected results from scanning the phpMussel test samples.
$Expected = [
    '1043d8e6c0deb7f7264952a163cbfe9f724251064f9c9d2ccbb3996ea79ebe1c:20882:pdf_standard_testfile.pdf' => 'Detected phpMussel-Testfile.PDF.Standard (pdf_standard_testfile.pdf)!',
    '14fb5b708076142cf38131ccc3827ff0a0ff28db1ee5db4583432cadafc8a4bf:658:ole_testfile.bin' => 'Detected phpMussel-Testfile.OLE.Standard (ole_testfile.bin)!',
    '4b4e349e8103d105b8dd0f5fce5ec9be0b263d203597e87abf3644089aea095f:19:hash_testfile_md5.txt' => 'Detected phpMussel-Testfile.HASH.MD5 (hash_testfile_md5.txt)!',
    '8b4413ceca5ba8b33f1af7d1ce82a108f26be2e3de9241ca9969ea47214a180a:5632:pe_sectional_testfile.exe' => 'Detected phpMussel-Testfile.PE.Sectional (pe_sectional_testfile.exe)!',
    '8e39388e6e605902d1192aecc5ea77f9a62547eb164562266c0060cf52cb6ec9:653:embedded.txt' => 'Detected phpMussel-Testfile.General.Standard (embedded.txt)!',
    '8e39388e6e605902d1192aecc5ea77f9a62547eb164562266c0060cf52cb6ec9:653:general_standard_testfile.txt' => 'Detected phpMussel-Testfile.General.Standard (general_standard_testfile.txt)!',
    '8e39388e6e605902d1192aecc5ea77f9a62547eb164562266c0060cf52cb6ec9:653:gz_testfile' => 'Detected phpMussel-Testfile.General.Standard (gz_testfile)!',
    'a00178f9d85e56c8067c5d6c234a48afd6631c9e3c90fe0717f4b7330360ef3b:5632:exe_standard_testfile.exe' => 'Detected phpMussel-Testfile.EXE.Standard (exe_standard_testfile.exe)!',
    'bf059f3112049d7299f9dc39397fe721c560e790611bfdc163adadbebb4e9ca9:13:hello.txt' => '',
    'c845b950f38399ae7fe4b3107cab5b46ac7c3e184dddfec97d4d164c00cb584a:491:coex_testfile.rtf' => 'Detected phpMussel-Testfile.CoEx (coex_testfile.rtf)!',
    'c8ff1888b2802f8824a59191d4ad0a7f5261840541044ca5313fd4ca0962063b:20:hash_testfile_sha1.txt' => 'Detected phpMussel-Testfile.HASH.SHA1 (hash_testfile_sha1.txt)!',
    'd188d46c87f2174c78ed4aaf8b0d24bfafc684c789df36572110355f59443ff7:632:graphics_standard_testfile.gif' => 'Detected phpMussel-Testfile.Graphics.Standard (graphics_standard_testfile.gif)!',
    'd1e1ec9461e107beee203d2c7f909d0dab026046a89d5b9a84bece02b5b93ca9:31662:swf_standard_testfile.swf' => 'Detected phpMussel-Testfile.SWF.Standard (swf_standard_testfile.swf)!',
    'd45d5d9df433aefeacaece6162b835e6474d6fcb707d24971322ec429707c58f:185:encrypted.zip' => 'Detected encrypted archive or container; Encrypted archives and containers not permitted (encrypted.zip)!',
    'dcacac499064454218823fbabff7e09b5b011c0c877ee6f215f35bffb195b6e9:654:ascii_standard_testfile.txt' => 'Detected phpMussel-Testfile.ASCII.Standard (ascii_standard_testfile.txt)!',
    'f90054161ed9c4ffcda720769cb1c563eb0fd0e770004db352c4e225522e9a93:22:hash_testfile_sha256.txt' => 'Detected phpMussel-Testfile.HASH.SHA256 (hash_testfile_sha256.txt)!',
    'fbb49f897c8f8310f6c5ecacbd541d6873b18c7119ba71688d1bcdd3d7ea98fe:1488:html_standard_testfile.html' => 'Detected phpMussel-Testfile.HTML.Standard (html_standard_testfile.html)!',
];

// Test scanning against the standard phpMussel test samples.
$Actual = $Scanner->scan($Samples, 3);
ksort($Actual);
if (serialize($Actual) !== serialize($Expected)) {
    echo 'Actual scan results don\'t match the expected scan results.' . PHP_EOL;
    exit(5);
}

// Test the PDF handler directly (embedded files, scripts, and object streams).
$Pdf = "%PDF-1.5\r" .
    "1 0 obj\r<</Type/Catalog/AA<</O<</S/JavaScript/JS(app.alert\\(1\\))>>>>>>\rendobj\r" .
    "2 0 obj\r<</Type/Filespec/UF(a.txt)/EF<</F 3 0 R>>>>\rendobj\r" .
    "3 0 obj\r<</Filter[/ASCII85Decode/ASCIIHexDecode]/Length 38>>\rstream\r" .
    "<~1cRBN2IeXT2J+^S1,(XG2J+m'2IeX%1,1r~>\rendstream\rendobj\r" .
    "4 0 obj\r<</S/JavaScript/JS<68656c6c6f28293b>>>\rendobj\r";
$Handler = new \phpMussel\Core\PdfHandler($Pdf);
$Entries = [];
while ($Handler->EntryNext()) {
    $Entries[] = [$Handler->EntryName(), $Handler->EntryRead(), $Handler->EntryActualSize()];
}
if ($Handler->ErrorState !== 0 || serialize($Entries) !== serialize([
    ['PDFJavaScript.js', 'app.alert(1)', 12],
    ['a.txt', 'Hello, world!', 13],
    ['PDFJavaScript.js', 'hello();', 8]
])) {
    echo 'The PDF handler didn\'t return the expected entries.' . PHP_EOL;
    exit(6);
}
$Handler = new \phpMussel\Core\PdfHandler('Not a PDF.');
if ($Handler->ErrorState !== 2 || $Handler->EntryNext()) {
    echo 'The PDF handler accepted something that isn\'t a PDF.' . PHP_EOL;
    exit(7);
}

// Test the OLE handler directly (PowerPoint embedded objects, and VBA macros within them).
$Fixture = $TestsPath . 'ole_vba_nested.ole';
$Handler = new \phpMussel\Core\OleHandler(is_readable($Fixture) ? file_get_contents($Fixture) : '');
$Outer = [];
while ($Handler->EntryNext()) {
    $Outer[] = [$Handler->EntryName(), $Handler->EntryRead()];
}
$Nested = [];
if (count($Outer) === 1 && $Outer[0][0] === 'ExOleObjStg.bin') {
    $Inner = new \phpMussel\Core\OleHandler($Outer[0][1]);
    while ($Inner->EntryNext()) {
        $Nested[] = [$Inner->EntryName(), $Inner->EntryRead()];
    }
}
if (
    $Handler->ErrorState !== 0
) {
    $Fail = '$Handler->ErrorState !== 0';
} elseif (
    count($Nested) !== 1
) {
    $Fail = 'count($Nested) !== 1';
} elseif (
    $Nested[0][0] !== 'Module1.bas'
) {
    $Fail = '$Nested[0][0] !== \'Module1.bas\'';
} elseif (
    strpos($Nested[0][1], "Sub action()\r\n") === false
) {
    $Fail = 'strpos($Nested[0][1], "Sub action()\\r\\n") === false';
} elseif (
    strpos($Nested[0][1], 'eicarPart2 = "C)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"') === false
) {
    $Fail = 'strpos($Nested[0][1], \'eicarPart2 = "C)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"\') === false';
}
if (isset($Fail)) {
    echo 'The OLE handler didn\'t return the expected entries.' . ' (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(8);
}
$Handler = new \phpMussel\Core\OleHandler('Not an OLE file.');
if ($Handler->ErrorState !== 2 || $Handler->EntryNext()) {
    echo 'The OLE handler accepted something that isn\'t an OLE file.' . PHP_EOL;
    exit(9);
}

// Test that the decompression limits are respected (and that zero or less means "use the default").
$Fixture = file_get_contents($TestsPath . 'ole_vba_nested.ole');
$Count = function (\phpMussel\Core\ArchiveHandler $Handler): array {
    $Out = [];
    while ($Handler->EntryNext()) {
        $Out[] = [$Handler->EntryName(), strlen($Handler->EntryRead())];
    }
    return $Out;
};
if (
    serialize($Count(new \phpMussel\Core\OleHandler($Fixture, 0, 1000))) !== serialize([['ExOleObjStg.bin', 1000]])
) {
    $Fail = 'serialize($Count(new \\phpMussel\\Core\\OleHandler($Fixture, 0, 1000))) !== serialize([[\'ExOleObjStg.bin\', 1000]])';
} elseif (
    serialize($Count(new \phpMussel\Core\OleHandler($Fixture, 2000))) !== serialize([['ExOleObjStg.bin', 2000]])
) {
    $Fail = 'serialize($Count(new \\phpMussel\\Core\\OleHandler($Fixture, 2000))) !== serialize([[\'ExOleObjStg.bin\', 2000]])';
} elseif (
    serialize($Count(new \phpMussel\Core\OleHandler($Fixture, -1, -1))) !== serialize([['ExOleObjStg.bin', 4608]])
) {
    $Fail = 'serialize($Count(new \\phpMussel\\Core\\OleHandler($Fixture, -1, -1))) !== serialize([[\'ExOleObjStg.bin\', 4608]])';
}
if (isset($Fail)) {
    echo 'The OLE handler didn\'t respect its decompression limits.' . ' (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(10);
}
$Compressed = gzcompress(str_repeat('A', 2000));
$Pdf = "%PDF-1.5\r2 0 obj\r<</Type/Filespec/UF(b.txt)/EF<</F 3 0 R>>>>\rendobj\r" .
    "3 0 obj\r<</Filter/FlateDecode/Length " . strlen($Compressed) . ">>\rstream\r" . $Compressed . "\rendstream\rendobj\r";
if (
    serialize($Count(new \phpMussel\Core\PdfHandler($Pdf))) !== serialize([['b.txt', 2000]])
) {
    $Fail = 'serialize($Count(new \\phpMussel\\Core\\PdfHandler($Pdf))) !== serialize([[\'b.txt\', 2000]])';
} elseif (
    serialize($Count(new \phpMussel\Core\PdfHandler($Pdf, 10))) !== serialize([['b.txt', 10]])
) {
    $Fail = 'serialize($Count(new \\phpMussel\\Core\\PdfHandler($Pdf, 10))) !== serialize([[\'b.txt\', 10]])';
} elseif (
    serialize($Count(new \phpMussel\Core\PdfHandler($Pdf, 0, 500))) !== serialize([['b.txt', 500]])
) {
    $Fail = 'serialize($Count(new \\phpMussel\\Core\\PdfHandler($Pdf, 0, 500))) !== serialize([[\'b.txt\', 500]])';
} elseif (
    serialize($Count(new \phpMussel\Core\PdfHandler($Pdf, -1, -1))) !== serialize([['b.txt', 2000]])
) {
    $Fail = 'serialize($Count(new \\phpMussel\\Core\\PdfHandler($Pdf, -1, -1))) !== serialize([[\'b.txt\', 2000]])';
}
if (isset($Fail)) {
    echo 'The PDF handler didn\'t respect its decompression limits.' . ' (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(11);
}
if (
    $Loader->readBytes($Loader->Configuration['files']['max_decompressed_entry_size']) !== 33554432
) {
    $Fail = '$Loader->readBytes($Loader->Configuration[\'files\'][\'max_decompressed_entry_size\']) !== 33554432';
} elseif (
    $Loader->readBytes($Loader->Configuration['files']['max_decompressed_total_size']) !== 134217728
) {
    $Fail = '$Loader->readBytes($Loader->Configuration[\'files\'][\'max_decompressed_total_size\']) !== 134217728';
}
if (isset($Fail)) {
    echo 'The decompression limit directives don\'t have the expected default values.' . ' (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(12);
}

// Test the compression handler (decompression bombs must be cut off at the limit).
$Context = deflate_init(ZLIB_ENCODING_GZIP, ['level' => 9]);
$Bomb = '';
$Zeros = str_repeat("\0", 1048576);
for ($Count = 0; $Count < 64; $Count++) {
    $Bomb .= deflate_add($Context, $Zeros, ZLIB_NO_FLUSH);
}
$Bomb .= deflate_add($Context, '', ZLIB_FINISH);
unset($Zeros, $Context);
$Decompress = function (string $Data, int $Max = 0): array {
    $Handler = new \phpMussel\Core\CompressionHandler($Data, $Max);
    $Unchanged = $Handler->TryEverything();
    return [$Unchanged, strlen($Handler->Data)];
};
$Layers = 'x';
for ($Count = 0; $Count < 20; $Count++) {
    $Layers = gzencode($Layers);
}
if (
    serialize($Decompress(gzencode('Hello, world!'))) !== serialize([false, 13])
) {
    $Fail = 'serialize($Decompress(gzencode(\'Hello, world!\'))) !== serialize([false, 13])';
} elseif (
    serialize($Decompress('Hello, world!')) !== serialize([true, 13])
) {
    $Fail = 'serialize($Decompress(\'Hello, world!\')) !== serialize([true, 13])';
} elseif (
    serialize($Decompress(gzencode('AAAA') . gzencode('BBBBBB'))) !== serialize([false, 10])
) {
    $Fail = 'serialize($Decompress(gzencode(\'AAAA\') . gzencode(\'BBBBBB\'))) !== serialize([false, 10])';
} elseif (
    serialize($Decompress(gzencode('AAAA') . gzencode('BBBBBB') . 'junk')) !== serialize([false, 10])
) {
    $Fail = 'serialize($Decompress(gzencode(\'AAAA\') . gzencode(\'BBBBBB\') . \'junk\')) !== serialize([false, 10])';
} elseif (
    serialize($Decompress(gzencode('AAAA') . gzencode('BBBBBB'), 7)) !== serialize([false, 7])
) {
    $Fail = 'serialize($Decompress(gzencode(\'AAAA\') . gzencode(\'BBBBBB\'), 7)) !== serialize([false, 7])';
} elseif (
    serialize($Decompress(gzencode('AAAA') . 'junk')) !== serialize([false, 4])
) {
    $Fail = 'serialize($Decompress(gzencode(\'AAAA\') . \'junk\')) !== serialize([false, 4])';
} elseif (
    serialize($Decompress($Bomb, 1000)) !== serialize([false, 1000])
) {
    $Fail = 'serialize($Decompress($Bomb, 1000)) !== serialize([false, 1000])';
} elseif (
    serialize($Decompress($Bomb, 1048576)) !== serialize([false, 1048576])
) {
    $Fail = 'serialize($Decompress($Bomb, 1048576)) !== serialize([false, 1048576])';
} elseif (
    $Decompress($Layers)[0] !== false
) {
    $Fail = '$Decompress($Layers)[0] !== false';
} elseif (
    $Decompress($Layers)[1] <= 1
) {
    $Fail = '$Decompress($Layers)[1] <= 1';
}
if (isset($Fail)) {
    echo 'The compression handler didn\'t handle GZ data (or limit decompressing) as expected.' . ' (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(13);
}
unset($Bomb, $Layers);
$Lzf = "\x02ABC\x20\x02";
if (
    \phpMussel\Core\CompressionHandler::lzfPrefixLength($Lzf, 100) !== 6
) {
    $Fail = '\\phpMussel\\Core\\CompressionHandler::lzfPrefixLength($Lzf, 100) !== 6';
} elseif (
    \phpMussel\Core\CompressionHandler::lzfPrefixLength($Lzf, 5) !== 4
) {
    $Fail = '\\phpMussel\\Core\\CompressionHandler::lzfPrefixLength($Lzf, 5) !== 4';
} elseif (
    \phpMussel\Core\CompressionHandler::lzfPrefixLength($Lzf, 2) !== 0
) {
    $Fail = '\\phpMussel\\Core\\CompressionHandler::lzfPrefixLength($Lzf, 2) !== 0';
} elseif (
    \phpMussel\Core\CompressionHandler::lzfPrefixLength("\x40\x00", 100) !== -1
) {
    $Fail = '\\phpMussel\\Core\\CompressionHandler::lzfPrefixLength("\\x40\\x00", 100) !== -1';
} elseif (
    \phpMussel\Core\CompressionHandler::lzfPrefixLength("\x05AB", 100) !== -1
) {
    $Fail = '\\phpMussel\\Core\\CompressionHandler::lzfPrefixLength("\\x05AB", 100) !== -1';
} elseif (
    \phpMussel\Core\CompressionHandler::lzfPrefixLength('Hello, world!', 100) !== -1
) {
    $Fail = '\\phpMussel\\Core\\CompressionHandler::lzfPrefixLength(\'Hello, world!\', 100) !== -1';
}
if (isset($Fail)) {
    echo 'The compression handler didn\'t work out the extent of LZF data as expected.' . ' (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(14);
}
if (function_exists('lzf_decompress')) {
    $Handler = new \phpMussel\Core\CompressionHandler($Lzf);
    $Handler->TryLzf();
    $Limited = new \phpMussel\Core\CompressionHandler($Lzf, 5);
    $Limited->TryLzf();
    if ($Handler->Data !== 'ABCABC' || $Limited->Data !== 'ABC') {
        echo 'The compression handler didn\'t handle LZF data as expected.' . PHP_EOL;
        exit(15);
    }
}
if (function_exists('bzopen')) {
    $Hello = base64_decode('QlpoOTFBWSZTWY6adwYAAAGVgGAEAEAGBJCAIAAiA0YhADCwQeSyHz8XckU4UJCOmncG');
    $Bomb = base64_decode('QlpoOTFBWSZTWVYC4ogAICBIAMAAAAQACCAAMMwFKaYCAbECAeLuSKcKEgrAXFEA');
    if (
        serialize($Decompress($Hello)) !== serialize([false, 13]) ||
        serialize($Decompress($Bomb)) !== serialize([false, 4194304]) ||
        serialize($Decompress($Bomb, 1000)) !== serialize([false, 1000])
    ) {
        echo 'The compression handler didn\'t handle BZ data (or limit decompressing) as expected.' . PHP_EOL;
        exit(16);
    }
}

// Test that handlers report when they've cut content off at a limit (and only then).
$Flags = function (string $Data, int $Max = 0): bool {
    $Handler = new \phpMussel\Core\CompressionHandler($Data, $Max);
    $Handler->TryEverything();
    return $Handler->Truncated;
};
$Bomb = gzencode(str_repeat('A', 5000));
$Layers = 'x';
for ($Count = 0; $Count < 20; $Count++) {
    $Layers = gzencode($Layers);
}
if (
    $Flags($Bomb) !== false
) {
    $Fail = '$Flags($Bomb) !== false';
} elseif (
    $Flags($Bomb, 5000) !== false
) {
    $Fail = '$Flags($Bomb, 5000) !== false';
} elseif (
    $Flags($Bomb, 4999) !== true
) {
    $Fail = '$Flags($Bomb, 4999) !== true';
} elseif (
    $Flags(gzencode('AAAA') . gzencode('BBBBBB'), 4) !== true
) {
    $Fail = '$Flags(gzencode(\'AAAA\') . gzencode(\'BBBBBB\'), 4) !== true';
} elseif (
    $Flags(gzencode('AAAA') . gzencode('BBBBBB'), 10) !== false
) {
    $Fail = '$Flags(gzencode(\'AAAA\') . gzencode(\'BBBBBB\'), 10) !== false';
} elseif (
    $Flags('Hello, world!') !== false
) {
    $Fail = '$Flags(\'Hello, world!\') !== false';
} elseif (
    $Flags($Layers) !== true
) {
    $Fail = '$Flags($Layers) !== true';
}
if (isset($Fail)) {
    echo 'The compression handler didn\'t report truncation as expected.' . ' (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(17);
}
unset($Bomb, $Layers);
$Fixture = file_get_contents($TestsPath . 'ole_vba_nested.ole');
$Ole = function (int $Entry, int $Total = 0) use ($Fixture): bool {
    $Handler = new \phpMussel\Core\OleHandler($Fixture, $Entry, $Total);
    while ($Handler->EntryNext()) {
        $Handler->EntryRead();
    }
    return $Handler->Truncated;
};
$Compressed = gzcompress(str_repeat('A', 2000));
$Pdf = "%PDF-1.5\r2 0 obj\r<</Type/Filespec/UF(b.txt)/EF<</F 3 0 R>>>>\rendobj\r" .
    "3 0 obj\r<</Filter/FlateDecode/Length " . strlen($Compressed) . ">>\rstream\r" . $Compressed . "\rendstream\rendobj\r";
$PdfFlag = function (int $Stream, int $Total = 0) use ($Pdf): bool {
    $Handler = new \phpMussel\Core\PdfHandler($Pdf, $Stream, $Total);
    while ($Handler->EntryNext()) {
        $Handler->EntryRead();
    }
    return $Handler->Truncated;
};
if (
    $Ole(0) !== false
) {
    $Fail = '$Ole(0) !== false';
} elseif (
    $Ole(1000) !== true
) {
    $Fail = '$Ole(1000) !== true';
} elseif (
    $Ole(0, 1000) !== true
) {
    $Fail = '$Ole(0, 1000) !== true';
} elseif (
    $PdfFlag(0) !== false
) {
    $Fail = '$PdfFlag(0) !== false';
} elseif (
    $PdfFlag(2000) !== false
) {
    $Fail = '$PdfFlag(2000) !== false';
} elseif (
    $PdfFlag(10) !== true
) {
    $Fail = '$PdfFlag(10) !== true';
} elseif (
    $PdfFlag(0, 500) !== true
) {
    $Fail = '$PdfFlag(0, 500) !== true';
}
if (isset($Fail)) {
    echo 'The OLE or PDF handler didn\'t report truncation as expected.' . ' (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(18);
}

// Test that the scanner records partial scans (and leaves the scan results themselves alone).
$Original = $Loader->Configuration['files']['scannable_threshold'];
$Loader->Configuration['files']['scannable_threshold'] = '10';
$Partial = $Scanner->scan($TestsPath . 'samples/hello.txt', 1);
$PartialFlag = $Scanner->wasPartial();
$PartialReasons = array_values($Loader->ScanResultsPartial);
$Loader->Configuration['files']['scannable_threshold'] = $Original;
$Full = $Scanner->scan($TestsPath . 'samples/hello.txt', 1);
if (
    !$PartialFlag
) {
    $Fail = '!$PartialFlag';
} elseif (
    $PartialReasons !== [['scannable_threshold']]
) {
    $Fail = '$PartialReasons !== [[\'scannable_threshold\']]';
} elseif (
    $Loader->InstanceCache['PartialScans'] !== 0
) {
    $Fail = '$Loader->InstanceCache[\'PartialScans\'] !== 0';
} elseif (
    $Scanner->wasPartial()
) {
    $Fail = '$Scanner->wasPartial()';
} elseif (
    $Loader->ScanResultsPartial !== []
) {
    $Fail = '$Loader->ScanResultsPartial !== []';
} elseif (
    array_values($Partial) !== [1]
) {
    $Fail = 'array_values($Partial) !== [1]';
} elseif (
    array_values($Full) !== [1]
) {
    $Fail = 'array_values($Full) !== [1]';
}
if (isset($Fail)) {
    echo 'The scanner didn\'t record partial scans as expected.' . ' (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(19);
}

// Test that encrypted content is reported as partial when encrypted archives aren't being blocked.
$Handler = new \phpMussel\Core\OleHandler(file_get_contents($TestsPath . 'ole_encrypted.ole'));
if ($Handler->ErrorState !== 0 || !$Handler->EntryIsEncrypted() || (new \phpMussel\Core\OleHandler($Fixture))->EntryIsEncrypted()) {
    echo 'The OLE handler didn\'t report encryption as expected.' . PHP_EOL;
    exit(20);
}
$Pdf = "%PDF-1.5\r1 0 obj\r<</Type/Catalog>>\rendobj\rtrailer\r<</Root 1 0 R/Encrypt 5 0 R>>\r";
$Handler = new \phpMussel\Core\PdfHandler($Pdf);
if (!$Handler->EntryIsEncrypted()) {
    echo 'The PDF handler didn\'t report encryption as expected.' . PHP_EOL;
    exit(21);
}
$Original = $Loader->Configuration['files']['block_encrypted_archives'];
$Loader->Configuration['files']['block_encrypted_archives'] = false;
$Reasons = [];
foreach (['samples/encrypted.zip', 'ole_encrypted.ole', 'samples/hello.txt'] as $Target) {
    $Scanner->scan($TestsPath . $Target, 1);
    $Reasons[$Target] = array_values($Loader->ScanResultsPartial);
}
/** Encrypted OLE files are blocked like other encrypted containers when blocking is enabled (so they aren't partial scans then). */
$Loader->Configuration['files']['block_encrypted_archives'] = true;
$Scanner->scan($TestsPath . 'ole_encrypted.ole', 1);
$Blocked = $Loader->ScanResultsPartial;
$BlockedText = implode(' ', $Loader->ScanResultsText);
$Loader->Configuration['files']['block_encrypted_archives'] = $Original;
if (
    $Reasons !== ['samples/encrypted.zip' => [['encrypted']], 'ole_encrypted.ole' => [['encrypted']], 'samples/hello.txt' => []]
) {
    $Fail = '$Reasons !== [\'samples/encrypted.zip\' => [[\'encrypted\']], \'ole_encrypted.ole\' => [[\'encrypted\']], \'samples/hello.txt\' => []]';
} elseif (
    $Blocked !== [] || stripos($BlockedText, 'encrypted') === false
) {
    $Fail = '$Blocked !== [] || stripos($BlockedText, \'encrypted\') === false';
}
if (isset($Fail)) {
    echo 'The scanner didn\'t record encrypted content as partial as expected.' . ' (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(22);
}

// Test that legacy Word, Excel and PowerPoint files which declare encryption are recognised as encrypted (and ones which don't aren't).
$LegacyOffice = [
    'ole_doc_plain.doc' => false,
    'ole_doc_encrypted.doc' => true,
    'ole_xls_plain.xls' => false,
    'ole_xls_encrypted.xls' => true,
    'ole_ppt_plain.ppt' => false,
    'ole_ppt_encrypted.ppt' => true,
    'ole_ppt_encsummary.ppt' => true,
    'ole_lo_plain.doc' => false,
    'ole_lo_encrypted.doc' => true,
    'ole_lo_plain.xls' => false,
    'ole_lo_encrypted.xls' => true,
];
foreach ($LegacyOffice as $File => $Expect) {
    $Handler = new \phpMussel\Core\OleHandler(file_get_contents($TestsPath . $File));
    if ($Handler->ErrorState !== 0 || $Handler->EntryIsEncrypted() !== $Expect) {
        echo 'The OLE handler didn\'t report the encryption of legacy Office files as expected. (failed check: ' . $File . ')' . PHP_EOL;
        exit(82);
    }
}
$Original = $Loader->Configuration['files']['block_encrypted_archives'];
$Loader->Configuration['files']['block_encrypted_archives'] = false;
foreach ($LegacyOffice as $File => $Expect) {
    $Scanner->scan($TestsPath . $File, 1);
    if (array_values($Loader->ScanResultsPartial) !== ($Expect ? [['encrypted']] : [])) {
        $Loader->Configuration['files']['block_encrypted_archives'] = $Original;
        echo 'The scanner didn\'t record encrypted legacy Office files as partial as expected. (failed check: ' . $File . ')' . PHP_EOL;
        exit(83);
    }
}
$Loader->Configuration['files']['block_encrypted_archives'] = $Original;

// Test that encrypted legacy Office files, and encrypted PDF documents, are blocked when encrypted archives are being blocked (and ones which aren't encrypted aren't).
$Loader->Configuration['files']['block_encrypted_archives'] = true;
foreach ($LegacyOffice as $File => $Expect) {
    $Scanner->scan($TestsPath . $File, 1);
    if ((stripos(implode(' ', $Loader->ScanResultsText), 'encrypted') !== false) !== $Expect || ($Expect && $Loader->ScanResultsPartial !== [])) {
        $Loader->Configuration['files']['block_encrypted_archives'] = $Original;
        echo 'The scanner didn\'t block encrypted legacy Office files as expected. (failed check: ' . $File . ')' . PHP_EOL;
        exit(92);
    }
}
$EncryptedPdfs = [
    /** [Description, content, whether it's encrypted] */
    ['classic trailer (LF)', "%PDF-1.4\n1 0 obj\n<</Type/Catalog>>\nendobj\nxref\n0 1\n0000000000 65535 f \ntrailer\n<</Size 1/Root 1 0 R\n/Encrypt 2 0 R>>\nstartxref\n0\n%%EOF\n", true],
    ['classic trailer (CR)', "%PDF-1.5\r1 0 obj\r<</Type/Catalog>>\rendobj\rtrailer\r<</Root 1 0 R/Encrypt 5 0 R>>\r", true],
    ['not encrypted', "%PDF-1.4\n1 0 obj\n<</Type/Catalog>>\nendobj\nxref\n0 1\n0000000000 65535 f \ntrailer\n<</Size 1/Root 1 0 R>>\nstartxref\n0\n%%EOF\n", false],
];
foreach ([true, false] as $Blocking) {
    $Loader->Configuration['files']['block_encrypted_archives'] = $Blocking;
    foreach ($EncryptedPdfs as [$Description, $Content, $Encrypted]) {
        $PdfPath = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'phpmussel_encpdf_' . getmypid() . '.pdf';
        file_put_contents($PdfPath, $Content . '% ' . ($Blocking ? 'on' : 'off') . $Description);
        $Scanner->scan($PdfPath, 1);
        unlink($PdfPath);
        $WasBlocked = stripos(implode(' ', $Loader->ScanResultsText), 'encrypted') !== false;
        $WasPartial = $Loader->ScanResultsPartial !== [];
        if ($WasBlocked !== ($Encrypted && $Blocking) || $WasPartial !== ($Encrypted && !$Blocking)) {
            $Loader->Configuration['files']['block_encrypted_archives'] = $Original;
            echo 'The scanner didn\'t handle encrypted PDF documents as expected. (failed check: ' . $Description . ', ' . ($Blocking ? 'blocking' : 'not blocking') . ')' . PHP_EOL;
            exit(93);
        }
    }
}
$Loader->Configuration['files']['block_encrypted_archives'] = $Original;

// Damaged legacy Office files mustn't break the OLE handler.
mt_srand(4321);
foreach (array_keys($LegacyOffice) as $File) {
    $Data = file_get_contents($TestsPath . $File);
    for ($Try = 0; $Try < 60; $Try++) {
        $Copy = $Data;
        for ($Flips = 0; $Flips < 1 + $Try % 5; $Flips++) {
            $Copy[mt_rand(0, strlen($Copy) - 1)] = chr(mt_rand(0, 255));
        }
        if ($Try % 4 === 0) {
            $Copy = substr($Copy, 0, mt_rand(0, strlen($Copy)));
        }
        try {
            $Handler = new \phpMussel\Core\OleHandler($Copy);
            $Handler->EntryIsEncrypted();
            while ($Handler->ErrorState === 0 && $Handler->EntryNext()) {
                $Handler->EntryRead();
            }
        } catch (\Throwable $Error) {
            echo 'The OLE handler failed on damaged data: ' . $Error->getMessage() . ' (' . $File . ', ' . $Try . ')' . PHP_EOL;
            exit(84);
        }
    }
}

// Test that the content of object streams is exposed (compression hides it from signatures otherwise).
$Objects = "<</S/Launch/F(cmd.exe)>> <</Type/Catalog/OpenAction 5 0 R>>";
$Header = "5 0 6 " . strlen("<</S/Launch/F(cmd.exe)>> ");
$Stream = gzcompress($Header . " " . $Objects);
$Pdf = "%PDF-1.5\r7 0 obj\r<</Type/ObjStm/N 2/First " . (strlen($Header) + 1) . "/Filter/FlateDecode/Length " . strlen($Stream) . ">>\rstream\r" .
    $Stream . "\rendstream\rendobj\r";
$Handler = new \phpMussel\Core\PdfHandler($Pdf);
$Found = [];
while ($Handler->EntryNext()) {
    $Found[$Handler->EntryName()] = $Handler->EntryRead();
}
if (
    $Handler->ErrorState !== 0
) {
    $Fail = '$Handler->ErrorState !== 0';
} elseif (
    count($Found) !== 1
) {
    $Fail = 'count($Found) !== 1';
} elseif (
    !isset($Found['PDFObjectStream'])
) {
    $Fail = '!isset($Found[\'PDFObjectStream\'])';
} elseif (
    strpos($Found['PDFObjectStream'], '/Launch') === false
) {
    $Fail = 'strpos($Found[\'PDFObjectStream\'], \'/Launch\') === false';
} elseif (
    strpos($Found['PDFObjectStream'], '/OpenAction') === false
) {
    $Fail = 'strpos($Found[\'PDFObjectStream\'], \'/OpenAction\') === false';
} elseif (
    strpos($Pdf, '/Launch') !== false
) {
    $Fail = 'strpos($Pdf, \'/Launch\') !== false';
}
if (isset($Fail)) {
    echo 'The PDF handler didn\'t expose the content of object streams as expected.' . ' (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(23);
}

// Test that the payloads of embedded objects (as in Word and Excel files) are exposed.
$Handler = new \phpMussel\Core\OleHandler(file_get_contents($TestsPath . 'ole_objectpool.ole'));
$Found = [];
while ($Handler->EntryNext()) {
    $Found[$Handler->EntryName()] = $Handler->EntryRead();
}
ksort($Found);
if (
    $Handler->ErrorState !== 0
) {
    $Fail = '$Handler->ErrorState !== 0';
} elseif (
    array_keys($Found) !== ['Ole10Native.bin', 'Package.bin', 'evil.exe']
) {
    $Fail = 'array_keys($Found) !== [\'Ole10Native.bin\', \'Package.bin\', \'evil.exe\']';
} elseif (
    substr($Found['evil.exe'], 0, 2) !== 'MZ'
) {
    $Fail = 'substr($Found[\'evil.exe\'], 0, 2) !== \'MZ\'';
} elseif (
    strlen($Found['evil.exe']) !== 132
) {
    $Fail = 'strlen($Found[\'evil.exe\']) !== 132';
} elseif (
    $Found['Ole10Native.bin'] !== 'junk'
) {
    $Fail = '$Found[\'Ole10Native.bin\'] !== \'junk\'';
} elseif (
    substr($Found['Package.bin'], 0, 4) !== "PK\x03\x04"
) {
    $Fail = 'substr($Found[\'Package.bin\'], 0, 4) !== "PK\\x03\\x04"';
} elseif (
    \phpMussel\Core\OleHandler::parseOle10Native('') !== ['', '']
) {
    $Fail = '\\phpMussel\\Core\\OleHandler::parseOle10Native(\'\') !== [\'\', \'\']';
} elseif (
    \phpMussel\Core\OleHandler::parseOle10Native("\xff\xff\xff\xff\x02\x00a\0b\0") !== ['b', "\x02\x00a\0b\0"]
) {
    $Fail = '\\phpMussel\\Core\\OleHandler::parseOle10Native("\\xff\\xff\\xff\\xff\\x02\\x00a\\0b\\0") !== [\'b\', "\\x02\\x00a\\0b\\0"]';
} elseif (
    \phpMussel\Core\OleHandler::parseOle10Native("\x20\0\0\0\x02\0..\\..\\x.exe\0\0\0\0\0\0\0\0\0\xff\xff\xff\x7f")[0] !== '..\\..\\x.exe'
) {
    $Fail = '\\phpMussel\\Core\\OleHandler::parseOle10Native("\\x20\\0\\0\\0\\x02\\0..\\\\..\\\\x.exe\\0\\0\\0\\0\\0\\0\\0\\0\\0\\xff\\xff\\xff\\x7f")[0] !== \'..\\\\..\\\\x.exe\'';
}
if (isset($Fail)) {
    echo 'The OLE handler didn\'t expose embedded objects as expected.' . ' (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(24);
}

// Test that file extensions come from the file name only (and not from any directory names in its path).
$Tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'phpmussel_ext_' . bin2hex(random_bytes(4));
mkdir($Tmp . DIRECTORY_SEPARATOR . 'x.png', 0777, true);
mkdir($Tmp . DIRECTORY_SEPARATOR . 'x.exe', 0777, true);
copy($Samples . '/general_standard_testfile.txt', $Tmp . '/x.png/payload');
copy($Samples . '/hello.txt', $Tmp . '/x.exe/hello');
$Lists = [$Loader->Configuration['files']['filetype_whitelist'], $Loader->Configuration['files']['filetype_blacklist']];
$Loader->Configuration['files']['filetype_whitelist'] = 'png*';
$Loader->Configuration['files']['filetype_blacklist'] = 'exe*';
$Whitelisted = array_values($Scanner->scan($Tmp . '/x.png/payload', 1));
$Blacklisted = array_values($Scanner->scan($Tmp . '/x.exe/hello', 1));
[$Loader->Configuration['files']['filetype_whitelist'], $Loader->Configuration['files']['filetype_blacklist']] = $Lists;
unlink($Tmp . '/x.png/payload');
unlink($Tmp . '/x.exe/hello');
rmdir($Tmp . '/x.png');
rmdir($Tmp . '/x.exe');
rmdir($Tmp);
if ($Whitelisted === [1] || $Blacklisted !== [1]) {
    echo 'Directory names in a file\'s path affected how its extension was determined.' . PHP_EOL;
    exit(25);
}

// Test the LZMA2 decoder directly (including limits, a deadline, and damaged data).
$Lzma2 = file_get_contents($TestsPath . 'lzma2_sample.lzma2');
$Decoder = new \phpMussel\Core\LzmaDecoder(1 << 24);
$Decoded = $Decoder->decodeLzma2($Lzma2);
$Capped = new \phpMussel\Core\LzmaDecoder(5000);
$Late = new \phpMussel\Core\LzmaDecoder(1 << 24, microtime(true) - 1);
$LateOut = $Late->decodeLzma2($Lzma2);
$Damaged = new \phpMussel\Core\LzmaDecoder(1 << 24);
$DamagedOut = $Damaged->decodeLzma2(substr($Lzma2, 0, 20000));
if (
    hash('sha256', $Decoded) !== '77a615d9b450124624c4c13b1d27820da66aa16997ee61b45152455349c9a894'
) {
    $Fail = 'hash(\'sha256\', $Decoded) !== \'77a615d9b450124624c4c13b1d27820da66aa16997ee61b45152455349c9a894\'';
} elseif (
    $Decoder->Truncated || $Decoder->Corrupt
) {
    $Fail = '$Decoder->Truncated || $Decoder->Corrupt';
} elseif (
    strlen($Capped->decodeLzma2($Lzma2)) !== 5000 || !$Capped->Truncated
) {
    $Fail = 'strlen($Capped->decodeLzma2($Lzma2)) !== 5000 || !$Capped->Truncated';
} elseif (
    !$Late->Truncated || strlen($LateOut) >= strlen($Decoded)
) {
    $Fail = '!$Late->Truncated || strlen($LateOut) >= strlen($Decoded)';
} elseif (
    !$Damaged->Corrupt || strlen($DamagedOut) >= strlen($Decoded) || strncmp($DamagedOut, $Decoded, strlen($DamagedOut)) !== 0
) {
    $Fail = '!$Damaged->Corrupt || strlen($DamagedOut) >= strlen($Decoded) || strncmp($DamagedOut, $Decoded, strlen($DamagedOut)) !== 0';
}
if (isset($Fail)) {
    echo 'The LZMA decoder didn\'t behave as expected.' . ' (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(26);
}

// Test that the filters reverse what the xz/7z filters (from liblzma) did.
$Vectors = [
    'x86' => ['6KptPAD5pE3pI2kaAKuhuOgnZGX/xpd66WCsJwDPEBfoRwcR/70SBenYzmb/maWM6E//6v+HFErprurMAERy/ej34cMAmRAP6ZXQOP/0NIXoMWSJ/wI5XHqs1EaTZ53H', '6KVtPAD5pE3pFmkaAKuhuOgSZGX/xpd66UOsJwDPEBfoIgcR/70SBemrzmb/maWM6Br/6v+HFErpcerMAERy/eiy4cMAmRAP6UjQOP/0NIXo3GOJ/wI5XHqs1EaTZ53H'],
    'arm' => ['FJrY6wC5q+gWsLzr/6GGkhjHdOv/it/hGqXP6wBqGdkcqOTrALEkgh658+sAXvhpIKN56/9TUpkitcfrANVYbiQkjev/TkwpJqW06//LG04ownjrAAwG0IjOIcworREL', 'EprY6wC5q+gSsLzr/6GGkhLHdOv/it/hEqXP6wBqGdkSqOTrALEkghK58+sAXvhpEqN56/9TUpkStcfrANVYbhIkjev/TkwpEqW06//LG04SwnjrAAwG0IjOIcworREL'],
    'armThumb' => ['/fLk/EdOs3HP9Mb6h5PtItbyDfi6zrJhF/dZ+eNqOfbG8b/45ozQVNX3zPqMzmcCQ/Mc/TrUdwvN94r8775oK1/1n/17jqPIMfIP/kx/21yV8HH/O1hTSr7sSpLBsNsY', '/fLi/EdOs3HP9MD6h5PtItbyA/i6zrJhF/dL+eNqOfbG8a345ozQVNX3tvqMzmcCQ/MC/TrUdwvN92z8775oK1/1ff17jqPIMfLp/Ux/21yV8Ef/O1hTSr7sSpLBsNsY'],
    'powerPc' => ['Sbh3cT3hU/tJdw097CaIbEmyofnPCTo1SRUWNQXgMA9K8ewtMDcmDkj9s+WN+S0rSvh0yb2KRK1KeXsxh9dOJkm6RNkM7HcKSbvV0ZpknH1JiSnlwE7CPx5uSVKQG2X/', 'Sbh3cT3hU/tJdw017CaIbEmyoenPCTo1SRUWHQXgMA9K8ewNMDcmDkj9s72N+S0rSvh0mb2KRK1KeXr5h9dOJkm6RJkM7HcKSbvViZpknH1JiSmVwE7CPx5uSVKQG2X/'],
    'sparc' => ['QB8bCcVMTR9AArjXb2B8h0A6+06UPRfGQDc2BbBGyWhADtCuQh3X/H/VRD2jm056f+CnP92t6j1AIFZ+O44eaUAx741bQnAJQCoUSh8j1Wt/2omFm1SjP9lXvqUsManj', 'QB8bCcVMTR9AArjVb2B8h0A6+0qUPRfGQDc1/7BGyWhADtCmQh3X/H/VRDOjm056f+CnM92t6j1AIFZwO44eaUAx731bQnAJQCoUOB8j1Wt/2olxm1SjP9lXvqUsManj'],
    'arm64' => ['qir+ldBlupBxRv+Q1gqW/R5z/5CBhShnOSD+lezMpOYO4P+QCc5qp64tALDBpnXKV2kBkMNhpr74a/+U7aiJfhdp/pX828gXpYcBlA3w/jX9vf+wzcOx3+CRgpLiylbm', 'qir+ldBlupBxRv+Q1gqW/R5z/5CBhShnMyD+lezMpOYO4P+QCc5qp64tALDBpnXKV2kBkMNhpr7qa/+U7aiJfgdp/pX828gXk4cBlA3w/jX9vf+wzcOx3+CRgpLiylbm'],
];
foreach ($Vectors as $Filter => $Pair) {
    if (\phpMussel\Core\CodecFilters::$Filter(base64_decode($Pair[0])) !== base64_decode($Pair[1])) {
        echo 'The ' . $Filter . ' filter didn\'t reverse its data as expected.' . PHP_EOL;
        exit(31);
    }
}
$Delta = \phpMussel\Core\CodecFilters::delta("\x01\x01\x01\x01\x01\x01", 2);
if ($Delta !== "\x01\x01\x02\x02\x03\x03" || \phpMussel\Core\CodecFilters::delta('ab', 5) !== 'ab') {
    echo 'The delta filter didn\'t reverse its data as expected.' . PHP_EOL;
    exit(32);
}

// Test the 7z handler (solid LZMA2 and filters; plain headers with LZMA, Deflate and Copy; encryption).
$SevenZip = function (string $File, int $Entry = 0, int $Total = 0) use ($TestsPath): array {
    $Handler = new \phpMussel\Core\SevenZipHandler(file_get_contents($TestsPath . $File), $Entry, $Total);
    $Found = [];
    while ($Handler->EntryNext()) {
        $Found[] = [
            $Handler->EntryName(),
            $Handler->EntryIsDirectory(),
            $Handler->EntryIsEncrypted(),
            substr(hash('sha256', $Handler->EntryRead()), 0, 12),
            $Handler->EntryActualSize(),
            $Handler->EntryCRC()
        ];
    }
    return [$Handler->ErrorState, $Handler->Truncated, $Found];
};
$Expect = [
    ['docs', true, false, 'e3b0c44298fc', 0, ''],
    ['docs/readme.txt', false, false, '58239887ee24', 1554, 'a898ae9'],
    ["docs/\u{e9}clair\u{1F600}.txt", false, false, '2ec6dd41b9e7', 615, '203272e3'],
    ['empty.txt', false, false, 'e3b0c44298fc', 0, ''],
    ['virus.txt', false, false, '8e39388e6e60', 653, '2c0f6de1'],
    ['prog.exe', false, false, '82822416798b', 6000, '3a0c5aad'],
    ['wave.raw', false, false, 'b29fb6dabc38', 3000, '1d7b09cc']
];
if (
    $SevenZip('7z_filters.7z') !== [0, false, $Expect]
) {
    $Fail = '$SevenZip(\'7z_filters.7z\') !== [0, false, $Expect]';
} elseif (
    $SevenZip('7z_plain.7z') !== [0, false, $Expect]
) {
    $Fail = '$SevenZip(\'7z_plain.7z\') !== [0, false, $Expect]';
} elseif (
    $SevenZip('7z_encrypted.7z') !== [0, false, [['secret.txt', false, true, 'e3b0c44298fc', 0, '']]]
) {
    $Fail = '$SevenZip(\'7z_encrypted.7z\') !== [0, false, [[\'secret.txt\', false, true, \'e3b0c44298fc\', 0, \'\']]]';
} elseif (
    (new \phpMussel\Core\SevenZipHandler('Not a 7z file.'))->ErrorState !== 2
) {
    $Fail = '(new \\phpMussel\\Core\\SevenZipHandler(\'Not a 7z file.\'))->ErrorState !== 2';
}
if (isset($Fail)) {
    echo 'The 7z handler didn\'t read the archives as expected.' . ' (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(27);
}

// Test the 7z handler's limits (a 40 MB bomb which is a few KB in size).
$Bomb = $SevenZip('7z_bomb.7z', 0, 1048576);
$BombSizes = array_column($Bomb[2], 4);
$Capped = $SevenZip('7z_filters.7z', 1000);
if (
    $Bomb[0] !== 0 || !$Bomb[1]
) {
    $Fail = '$Bomb[0] !== 0 || !$Bomb[1]';
} elseif (
    array_sum($BombSizes) > 1048576
) {
    $Fail = 'array_sum($BombSizes) > 1048576';
} elseif (
    !$Capped[1]
) {
    $Fail = '!$Capped[1]';
} elseif (
    max(array_column($Capped[2], 4)) !== 1000
) {
    $Fail = 'max(array_column($Capped[2], 4)) !== 1000';
} elseif (
    in_array($Capped[2][5][5], [''], true) === false
) {
    $Fail = 'in_array($Capped[2][5][5], [\'\'], true) === false';
}
if (isset($Fail)) {
    echo 'The 7z handler didn\'t enforce its limits as expected.' . ' (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(28);
}

// Test that damaged 7z archives never cause errors (every truncation, and byte changes throughout).
$Original = file_get_contents($TestsPath . '7z_filters.7z');
$Length = strlen($Original);
mt_srand(7);
for ($Try = 0; $Try < $Length + 400; $Try++) {
    $Copy = $Try < $Length ? substr($Original, 0, $Try) : $Original;
    if ($Try >= $Length) {
        $Copy[mt_rand(0, $Length - 1)] = chr(mt_rand(0, 255));
        $Copy[mt_rand(0, $Length - 1)] = chr(mt_rand(0, 255));
    }
    try {
        $Handler = new \phpMussel\Core\SevenZipHandler($Copy, 100000, 1000000);
        while ($Handler->EntryNext()) {
            $Handler->EntryName();
            $Handler->EntryIsEncrypted();
            $Handler->EntryRead();
            $Handler->EntryCRC();
        }
    } catch (\Throwable $Error) {
        echo 'The 7z handler failed on damaged data: ' . $Error->getMessage() . PHP_EOL;
        exit(29);
    }
}
unset($Copy, $Original, $Handler);

// Test scanning 7z archives (contents are scanned; encrypted archives are blocked or noted as partial).
$Scanner->scan($TestsPath . '7z_filters.7z', 1);
$Found = implode(' ', $Loader->ScanResultsText);
$Original = $Loader->Configuration['files']['block_encrypted_archives'];
$Loader->Configuration['files']['block_encrypted_archives'] = false;
$Scanner->scan($TestsPath . '7z_encrypted.7z', 1);
$NotBlocked = [array_values($Loader->ScanResultsPartial), implode(' ', $Loader->ScanResultsText)];
$Loader->Configuration['files']['block_encrypted_archives'] = true;
$Scanner->scan($TestsPath . '7z_encrypted.7z', 1);
$Blocked = implode(' ', $Loader->ScanResultsText);
$Loader->Configuration['files']['block_encrypted_archives'] = $Original;
if (
    strpos($Found, 'phpMussel-Testfile.General.Standard') === false
) {
    $Fail = 'strpos($Found, \'phpMussel-Testfile.General.Standard\') === false';
} elseif (
    $NotBlocked[0] !== [['encrypted']]
) {
    $Fail = '$NotBlocked[0] !== [[\'encrypted\']]';
} elseif (
    strpos($NotBlocked[1], 'encrypted') !== false
) {
    $Fail = 'strpos($NotBlocked[1], \'encrypted\') !== false';
} elseif (
    strpos($Blocked, 'phpMussel-Testfile') !== false
) {
    $Fail = 'strpos($Blocked, \'phpMussel-Testfile\') !== false';
} elseif (
    stripos($Blocked, 'encrypted') === false
) {
    $Fail = 'stripos($Blocked, \'encrypted\') === false';
}
if (isset($Fail)) {
    echo 'The scanner didn\'t scan 7z archives as expected.' . ' (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(30);
}

// Test xz and lzma decompression (made by the real xz tool): every kind of layout, filters, limits, and damage.
$Text = 'e6807fae5aca44589a43a02a7706bf70e640a0c19830ba0e928760d1963a1c09';
$Exe = '9fef86ed4c7a22527e8f31b8388b4052e389ed98dbc686ae4e5ae4646f2aa8c2';
$Decompress = function (string $File, int $Max = 0) use ($TestsPath): array {
    $Handler = new \phpMussel\Core\CompressionHandler(file_get_contents($TestsPath . $File), $Max);
    $Same = $Handler->TryEverything();
    return [hash('sha256', $Handler->Data), $Handler->Truncated, $Same, strlen($Handler->Data)];
};
$Bomb = $Decompress('xz_bomb.xz', 1048576);
$Ia64 = $Decompress('xz_ia64.xz');
if (
    $Decompress('xz_text.xz') !== [$Text, false, false, 3690]
) {
    $Fail = '$Decompress(\'xz_text.xz\') !== [$Text, false, false, 3690]';
} elseif (
    $Decompress('xz_blocks.xz') !== [$Text, false, false, 3690]
) {
    $Fail = '$Decompress(\'xz_blocks.xz\') !== [$Text, false, false, 3690]';
} elseif (
    $Decompress('xz_multi.xz') !== ['7ce4c24258ccc203e286f58943b9e889417a60f44c8bd8e47252d5465466c889', false, false, 6190]
) {
    $Fail = '$Decompress(\'xz_multi.xz\') !== [\'7ce4c24258ccc203e286f58943b9e889417a60f44c8bd8e47252d5465466c889\', false, false, 6190]';
} elseif (
    $Decompress('xz_chain.xz') !== [$Exe, false, false, 2500]
) {
    $Fail = '$Decompress(\'xz_chain.xz\') !== [$Exe, false, false, 2500]';
} elseif (
    $Decompress('lzma_text.lzma') !== [$Text, false, false, 3690]
) {
    $Fail = '$Decompress(\'lzma_text.lzma\') !== [$Text, false, false, 3690]';
} elseif (
    $Decompress('lzma_odd.lzma') !== [$Text, false, false, 3690]
) {
    $Fail = '$Decompress(\'lzma_odd.lzma\') !== [$Text, false, false, 3690]';
} elseif (
    $Bomb[3] > 1048576 || !$Bomb[1] || $Bomb[2]
) {
    $Fail = '$Bomb[3] > 1048576 || !$Bomb[1] || $Bomb[2]';
} elseif (
    $Decompress('xz_bomb.xz')[3] !== 3145728
) {
    $Fail = '$Decompress(\'xz_bomb.xz\')[3] !== 3145728';
} elseif (
    !$Ia64[1] || !$Ia64[2] || $Ia64[0] !== hash_file('sha256', $TestsPath . 'xz_ia64.xz')
) {
    $Fail = '!$Ia64[1] || !$Ia64[2] || $Ia64[0] !== hash_file(\'sha256\', $TestsPath . \'xz_ia64.xz\')';
}
if (isset($Fail)) {
    echo 'The xz or lzma decompression didn\'t produce the expected results.' . ' (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(33);
}

// Test that damaged xz and lzma data never causes errors, and that ordinary files aren't mistaken for them.
mt_srand(5);
foreach (['xz_text.xz', 'xz_blocks.xz', 'xz_multi.xz', 'lzma_text.lzma'] as $File) {
    $Original = file_get_contents($TestsPath . $File);
    $Length = strlen($Original);
    for ($Try = 0; $Try < $Length + 150; $Try++) {
        $Copy = $Try < $Length ? substr($Original, 0, $Try) : $Original;
        if ($Try >= $Length) {
            $Copy[mt_rand(0, $Length - 1)] = chr(mt_rand(0, 255));
            $Copy[mt_rand(0, $Length - 1)] = chr(mt_rand(0, 255));
        }
        try {
            (new \phpMussel\Core\CompressionHandler($Copy, 100000))->TryEverything();
        } catch (\Throwable $Error) {
            echo 'The decompression failed on damaged data: ' . $Error->getMessage() . PHP_EOL;
            exit(34);
        }
    }
}
$Checked = 0;
foreach (glob($Samples . DIRECTORY_SEPARATOR . '*') as $File) {
    $Data = file_get_contents($File);
    $Handler = new \phpMussel\Core\CompressionHandler($Data);
    if ($Handler->TryXz() === 0 || $Handler->TryLzma() === 0) {
        echo 'A file was mistaken for xz or lzma data: ' . basename($File) . PHP_EOL;
        exit(35);
    }
    $Checked++;
}
for ($Try = 0; $Try < 500; $Try++) {
    $Handler = new \phpMussel\Core\CompressionHandler(chr(0x5D) . random_bytes(12) . "\0" . random_bytes(mt_rand(0, 3000)));
    $Handler->TryLzma();
}
if ($Checked < 5) {
    echo 'Too few samples were checked.' . PHP_EOL;
    exit(36);
}

// Test scanning xz archives and files (what's inside is scanned).
$Found = [];
foreach (['xz_virus.xz', 'xz_virus.tar.xz'] as $File) {
    $Scanner->scan($TestsPath . $File, 1);
    $Found[$File] = strpos(implode(' ', $Loader->ScanResultsText), 'phpMussel-Testfile.General.Standard') !== false;
}
if (in_array(false, $Found, true)) {
    echo 'The scanner didn\'t scan inside xz files as expected.' . PHP_EOL;
    exit(37);
}

// Test the phar handler (parsed by hand, made by PHP's own Phar class; metadata must be exposed but never unserialized).
$Pharlike = function (string $Class, string $File, int $Entry = 0, int $Total = 0) use ($TestsPath): array {
    $Class = '\phpMussel\Core\\' . $Class;
    $Handler = new $Class(file_get_contents($TestsPath . $File), $Entry, $Total);
    $Out = [];
    while ($Handler->EntryNext()) {
        $Content = $Handler->EntryRead($Handler->EntryActualSize());
        $CRC = $Handler->EntryCRC();
        $Out[] = [$Handler->EntryName(), strlen($Content), $CRC === '' ? '-' : (ltrim(hash('crc32b', $Content), '0') === ltrim($CRC, '0') ? 'ok' : 'bad')];
    }
    return [$Handler->ErrorState, $Handler->Truncated, $Out];
};
$PharPlain = $Pharlike('PharHandler', 'phar_plain.phar');
$PharGz = $Pharlike('PharHandler', 'phar_gz.phar');
$PharBomb = $Pharlike('PharHandler', 'phar_bomb.phar', 1048576);
$PharTotal = $Pharlike('PharHandler', 'phar_plain.phar', 0, 300);
$Meta = (new \phpMussel\Core\PharHandler(file_get_contents($TestsPath . 'phar_plain.phar')));
$Meta->EntryNext();
$Meta->EntryNext();
if (
    $PharPlain[0] !== 0 || $PharPlain[1]
) {
    $Fail = '$PharPlain[0] !== 0 || $PharPlain[1]';
} elseif (
    array_column($PharPlain[2], 0) !== ['.phar/stub.php', '.phar/metadata', '.phar/metadata/hello.txt', 'hello.txt', 'src/code.php', 'virus.txt']
) {
    $Fail = 'array_column($PharPlain[2], 0) !== [\'.phar/stub.php\', \'.phar/metadata\', \'.phar/metadata/hello.txt\', \'hello.txt\', \'src/code.php\', \'virus.txt\']';
} elseif (
    array_column($PharPlain[2], 1) !== [72, 105, 25, 14, 17, 653]
) {
    $Fail = 'array_column($PharPlain[2], 1) !== [72, 105, 25, 14, 17, 653]';
} elseif (
    array_column($PharPlain[2], 2) !== ['ok', '-', '-', 'ok', 'ok', 'ok']
) {
    $Fail = 'array_column($PharPlain[2], 2) !== [\'ok\', \'-\', \'-\', \'ok\', \'ok\', \'ok\']';
} elseif (
    $PharGz[0] !== 0 || $PharGz[1]
) {
    $Fail = '$PharGz[0] !== 0 || $PharGz[1]';
} elseif (
    array_column($PharGz[2], 1) !== [72, 105, 25, 1400, 653]
) {
    $Fail = 'array_column($PharGz[2], 1) !== [72, 105, 25, 1400, 653]';
} elseif (
    array_column($PharGz[2], 2) !== ['ok', '-', '-', 'ok', 'ok']
) {
    $Fail = 'array_column($PharGz[2], 2) !== [\'ok\', \'-\', \'-\', \'ok\', \'ok\']';
} elseif (
    $PharBomb[0] !== 0 || !$PharBomb[1] || $PharBomb[2][1][1] > 1048576 || $PharBomb[2][1][2] !== '-'
) {
    $Fail = '$PharBomb[0] !== 0 || !$PharBomb[1] || $PharBomb[2][1][1] > 1048576 || $PharBomb[2][1][2] !== \'-\'';
} elseif (
    !$PharTotal[1]
) {
    $Fail = '!$PharTotal[1]';
} elseif (
    $Meta->EntryName() !== '.phar/metadata' || strpos($Meta->EntryRead(), 'O:11:"ArrayObject"') === false
) {
    $Fail = '$Meta->EntryName() !== \'.phar/metadata\' || strpos($Meta->EntryRead(), \'O:11:"ArrayObject"\') === false';
}
if (isset($Fail)) {
    echo 'The phar handler didn\'t produce the expected results.' . ' (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(38);
}

// Test that things that merely mention the phar token aren't mistaken for phars, and that damaged phars never cause errors.
foreach ([
    "<?php\necho 1;\n__HALT_COMPILER();\nSome data.",
    "<?php\n__HALT_COMPILER(); ?>\n" . str_repeat("\xFF", 64),
    "<?php\n__HALT_COMPILER(); ?>\n" . pack('V', 0xFFFFFFF0) . str_repeat("\0", 40),
    "<?php\n__HALT_COMPILER(); ?>\n" . pack('VVvVVV', 14, 0xFFFFFFF, 0x1100, 0, 0xFFFFFFF, 0) . 'xxxx'
] as $Fake) {
    if ((new \phpMussel\Core\PharHandler($Fake))->ErrorState !== 2 || !\phpMussel\Core\PharHandler::mightBe($Fake)) {
        echo 'A non-phar was treated as a phar.' . PHP_EOL;
        exit(39);
    }
}
mt_srand(11);
foreach (['phar_plain.phar', 'phar_gz.phar'] as $File) {
    $Original = file_get_contents($TestsPath . $File);
    $Length = strlen($Original);
    for ($Try = 0; $Try < $Length + 300; $Try++) {
        $Copy = $Try < $Length ? substr($Original, 0, $Try) : $Original;
        if ($Try >= $Length) {
            for ($Flips = 0; $Flips < 3; $Flips++) {
                $Copy[mt_rand(0, $Length - 1)] = chr(mt_rand(0, 255));
            }
        }
        try {
            $Handler = new \phpMussel\Core\PharHandler($Copy, 100000, 1000000);
            while ($Handler->EntryNext()) {
                $Handler->EntryRead($Handler->EntryActualSize());
            }
        } catch (\Throwable $Error) {
            echo 'The phar handler failed on damaged data: ' . $Error->getMessage() . PHP_EOL;
            exit(40);
        }
    }
}

// Test the ar handler (GNU and BSD names, symbol tables, and Debian packages).
$ArGnu = $Pharlike('ArHandler', 'ar_gnu.a');
$ArBsd = $Pharlike('ArHandler', 'ar_bsd.a');
$Deb = $Pharlike('ArHandler', 'deb_virus.deb');
$ArCap = $Pharlike('ArHandler', 'ar_gnu.a', 100);
$Arlen = strlen(file_get_contents($TestsPath . 'ar_gnu.a'));
$ArData = file_get_contents($TestsPath . 'ar_gnu.a');
if (
    $ArGnu !== [0, false, [['hello.txt', 14, '-'], ['a_rather_long_member_name.txt', 15, '-'], ['virus.txt', 653, '-']]]
) {
    $Fail = '$ArGnu !== [0, false, [[\'hello.txt\', 14, \'-\'], [\'a_rather_long_member_name.txt\', 15, \'-\'], [\'virus.txt\', 653, \'-\']]]';
} elseif (
    $ArBsd !== [0, false, [['hello world.txt', 12, '-'], ['virus.txt', 653, '-']]]
) {
    $Fail = '$ArBsd !== [0, false, [[\'hello world.txt\', 12, \'-\'], [\'virus.txt\', 653, \'-\']]]';
} elseif (
    $Deb[0] !== 0 || $Deb[1] || array_column($Deb[2], 0) !== ['debian-binary', 'control.tar.xz', 'data.tar.xz']
) {
    $Fail = '$Deb[0] !== 0 || $Deb[1] || array_column($Deb[2], 0) !== [\'debian-binary\', \'control.tar.xz\', \'data.tar.xz\']';
} elseif (
    !$ArCap[1] || $ArCap[2][2][1] !== 100
) {
    $Fail = '!$ArCap[1] || $ArCap[2][2][1] !== 100';
} elseif (
    (new \phpMussel\Core\ArHandler('!<thin>' . "\n" . str_repeat("\0", 100)))->ErrorState !== 2
) {
    $Fail = '(new \\phpMussel\\Core\\ArHandler(\'!<thin>\' . "\\n" . str_repeat("\\0", 100)))->ErrorState !== 2';
} elseif (
    (new \phpMussel\Core\ArHandler('Not an archive.'))->ErrorState !== 2
) {
    $Fail = '(new \\phpMussel\\Core\\ArHandler(\'Not an archive.\'))->ErrorState !== 2';
}
if (isset($Fail)) {
    echo 'The ar handler didn\'t produce the expected results.' . ' (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(41);
}
mt_srand(12);
for ($Try = 0; $Try < $Arlen + 300; $Try++) {
    $Copy = $Try < $Arlen ? substr($ArData, 0, $Try) : $ArData;
    if ($Try >= $Arlen) {
        for ($Flips = 0; $Flips < 3; $Flips++) {
            $Copy[mt_rand(0, $Arlen - 1)] = chr(mt_rand(0, 255));
        }
    }
    try {
        $Handler = new \phpMussel\Core\ArHandler($Copy, 100000, 1000000);
        while ($Handler->EntryNext()) {
            $Handler->EntryRead($Handler->EntryActualSize());
        }
    } catch (\Throwable $Error) {
        echo 'The ar handler failed on damaged data: ' . $Error->getMessage() . PHP_EOL;
        exit(42);
    }
}

// Test scanning phars, ar archives and Debian packages (what's inside is scanned).
$Found = [];
foreach (['phar_plain.phar', 'phar_gz.phar', 'ar_gnu.a', 'ar_bsd.a', 'deb_virus.deb'] as $File) {
    $Scanner->scan($TestsPath . $File, 1);
    $Found[$File] = strpos(implode(' ', $Loader->ScanResultsText), 'phpMussel-Testfile.General.Standard') !== false;
}
if (in_array(false, $Found, true)) {
    echo 'The scanner didn\'t scan inside phars, ar archives or Debian packages as expected.' . PHP_EOL;
    exit(43);
}

// Test zstd decompression (made by the real libzstd): single and multiple frames, raw and compressed blocks, limits, and dictionaries.
$ZstdText = 'f8e412b7f51472db429d27742dc62ae69345b468126d9c64a5da5ddf538a5c95';
$ZstdVirus = hash_file('sha256', $Samples . DIRECTORY_SEPARATOR . 'general_standard_testfile.txt');
$Zstd = function (string $File, int $Max = 0) use ($TestsPath): array {
    $Handler = new \phpMussel\Core\CompressionHandler(file_get_contents($TestsPath . $File), $Max);
    $Same = $Handler->TryEverything();
    return [hash('sha256', $Handler->Data), $Handler->Truncated, $Same, strlen($Handler->Data)];
};
$ZstdBomb = $Zstd('zst_bomb.zst', 1048576);
$ZstdDict = $Zstd('zst_dict.zst');
$ZstdDecoder = new \phpMussel\Core\ZstdDecoder(1073741824, microtime(true) - 1);
$ZstdCut = $ZstdDecoder->decode(file_get_contents($TestsPath . 'zst_text.zst'));
$ZstdDictDecoder = new \phpMussel\Core\ZstdDecoder(1048576);
$ZstdDictDecoder->decode(file_get_contents($TestsPath . 'zst_dict.zst'));
if (
    $Zstd('zst_text.zst') !== [$ZstdText, false, false, 25629]
) {
    $Fail = '$Zstd(\'zst_text.zst\') !== [$ZstdText, false, false, 25629]';
} elseif (
    $Zstd('zst_one.zst') !== [$ZstdText, false, false, 25629]
) {
    $Fail = '$Zstd(\'zst_one.zst\') !== [$ZstdText, false, false, 25629]';
} elseif (
    $Zstd('zst_multi.zst') !== [$ZstdText, false, false, 25629]
) {
    $Fail = '$Zstd(\'zst_multi.zst\') !== [$ZstdText, false, false, 25629]';
} elseif (
    $Zstd('zst_raw.zst') !== ['87a9e0aaf3c81f80d079d3a1d5ee63e55c1e0ab31cdad954ec8c4492698450cc', false, false, 3000]
) {
    $Fail = '$Zstd(\'zst_raw.zst\') !== [\'87a9e0aaf3c81f80d079d3a1d5ee63e55c1e0ab31cdad954ec8c4492698450cc\', false, false, 3000]';
} elseif (
    $Zstd('zst_virus.zst')[0] !== $ZstdVirus
) {
    $Fail = '$Zstd(\'zst_virus.zst\')[0] !== $ZstdVirus';
} elseif (
    $Zstd('zst_virus.tar.zst')[3] !== 10240
) {
    $Fail = '$Zstd(\'zst_virus.tar.zst\')[3] !== 10240';
} elseif (
    $Zstd('zst_bomb.zst')[3] !== 3145728 || $Zstd('zst_bomb.zst')[1]
) {
    $Fail = '$Zstd(\'zst_bomb.zst\')[3] !== 3145728 || $Zstd(\'zst_bomb.zst\')[1]';
} elseif (
    $ZstdBomb[3] > 1048576 || !$ZstdBomb[1] || $ZstdBomb[2]
) {
    $Fail = '$ZstdBomb[3] > 1048576 || !$ZstdBomb[1] || $ZstdBomb[2]';
} elseif (
    !$ZstdDict[1] || !$ZstdDict[2] || !$ZstdDictDecoder->Dictionary || $ZstdDictDecoder->Corrupt
) {
    $Fail = '!$ZstdDict[1] || !$ZstdDict[2] || !$ZstdDictDecoder->Dictionary || $ZstdDictDecoder->Corrupt';
} elseif (
    !$ZstdCut || strlen($ZstdCut) >= 25629
) {
    $Fail = '!$ZstdCut || strlen($ZstdCut) >= 25629';
} elseif (
    \phpMussel\Core\ZstdDecoder::looksLikeZstd('Not zstd data') || !\phpMussel\Core\ZstdDecoder::looksLikeZstd("\x28\xB5\x2F\xFD\0")
) {
    $Fail = '\\phpMussel\\Core\\ZstdDecoder::looksLikeZstd(\'Not zstd data\') || !\\phpMussel\\Core\\ZstdDecoder::looksLikeZstd("\\x28\\xB5\\x2F\\xFD\\0")';
}
if (isset($Fail)) {
    echo 'The zstd decompression didn\'t produce the expected results.' . ' (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(44);
}

// Test that damaged zstd data never causes errors (and never exceeds the limit).
mt_srand(13);
foreach (['zst_text.zst', 'zst_multi.zst', 'zst_raw.zst', 'zst_virus.tar.zst'] as $File) {
    $Original = file_get_contents($TestsPath . $File);
    $Length = strlen($Original);
    for ($Try = 0; $Try < 400; $Try++) {
        $Copy = $Original;
        if ($Try % 3 === 0) {
            $Copy = substr($Copy, 0, mt_rand(0, $Length));
        } else {
            for ($Flips = 0; $Flips < 1 + $Try % 5; $Flips++) {
                $Copy[mt_rand(0, $Length - 1)] = chr(mt_rand(0, 255));
            }
        }
        try {
            $Damaged = (new \phpMussel\Core\ZstdDecoder(200000, microtime(true) + 5))->decode($Copy);
            (new \phpMussel\Core\CompressionHandler($Copy, 200000))->TryEverything();
        } catch (\Throwable $Error) {
            echo 'The zstd decompression failed on damaged data: ' . $Error->getMessage() . PHP_EOL;
            exit(45);
        }
        if (strlen($Damaged) > 200000) {
            echo 'The zstd decompression exceeded its limit.' . PHP_EOL;
            exit(46);
        }
    }
}

// Test scanning zstd files and Debian packages using zstd (what's inside is scanned).
$Found = [];
foreach (['zst_virus.zst', 'zst_virus.tar.zst', 'deb_zst.deb'] as $File) {
    $Scanner->scan($TestsPath . $File, 1);
    $Found[$File] = strpos(implode(' ', $Loader->ScanResultsText), 'phpMussel-Testfile.General.Standard') !== false;
}
if (in_array(false, $Found, true)) {
    echo 'The scanner didn\'t scan inside zstd files as expected.' . PHP_EOL;
    exit(47);
}

// Test bzip2 decompression (with the decoder written in PHP, and through the compression handler, which uses the bz2 extension when it's available).
$BzText = '816d5db706b1974b12728bd618d512cc2082383ae0f85024f6c5d35440cb8a1b';
$Bz = function (string $File, int $Max = 0) use ($TestsPath): array {
    $Decoder = new \phpMussel\Core\Bzip2Decoder($Max > 0 ? $Max : 1073741824);
    $Data = $Decoder->decode(file_get_contents($TestsPath . $File));
    $Handler = new \phpMussel\Core\CompressionHandler(file_get_contents($TestsPath . $File), $Max);
    $Same = $Handler->TryEverything();
    return [[hash('sha256', $Data), $Decoder->Truncated, $Decoder->Corrupt, strlen($Data)], [hash('sha256', $Handler->Data), $Handler->Truncated, $Same, strlen($Handler->Data)]];
};
$BzBomb = $Bz('bz_bomb.bz2', 1048576);
$BzBombFull = $Bz('bz_bomb.bz2');
$BzOk = [[$BzText, false, false, 148587], [$BzText, false, false, 148587]];
$BzVirus = $Bz('bz_virus.bz2');
if (
    $Bz('bz_text.bz2') !== [[$BzText, false, false, 148587], [$BzText, false, false, 148587]]
) {
    $Fail = '$Bz(\'bz_text.bz2\') !== [[$BzText, false, false, 148587], [$BzText, false, false, 148587]]';
} elseif (
    $Bz('bz_multi.bz2') !== [[$BzText, false, false, 148587], [$BzText, false, false, 148587]]
) {
    $Fail = '$Bz(\'bz_multi.bz2\') !== [[$BzText, false, false, 148587], [$BzText, false, false, 148587]]';
} elseif (
    $BzVirus[0][0] !== hash_file('sha256', $Samples . DIRECTORY_SEPARATOR . 'general_standard_testfile.txt')
) {
    $Fail = '$BzVirus[0][0] !== hash_file(\'sha256\', $Samples . DIRECTORY_SEPARATOR . \'general_standard_testfile.txt\')';
} elseif (
    $BzVirus[1][0] !== $BzVirus[0][0]
) {
    $Fail = '$BzVirus[1][0] !== $BzVirus[0][0]';
} elseif (
    $Bz('bz_virus.tar.bz2')[0][3] !== 10240
) {
    $Fail = '$Bz(\'bz_virus.tar.bz2\')[0][3] !== 10240';
} elseif (
    $BzBombFull[0][3] !== 3145728 || $BzBombFull[0][1] || $BzBombFull[1][3] !== 3145728
) {
    $Fail = '$BzBombFull[0][3] !== 3145728 || $BzBombFull[0][1] || $BzBombFull[1][3] !== 3145728';
} elseif (
    $BzBomb[0][3] > 1048576 || !$BzBomb[0][1] || !$BzBomb[1][1] || $BzBomb[1][3] > 1048576
) {
    $Fail = '$BzBomb[0][3] > 1048576 || !$BzBomb[0][1] || !$BzBomb[1][1] || $BzBomb[1][3] > 1048576';
} elseif (
    \phpMussel\Core\Bzip2Decoder::looksLikeBzip2('Not bzip2 data') || !\phpMussel\Core\Bzip2Decoder::looksLikeBzip2(file_get_contents($TestsPath . 'bz_text.bz2'))
) {
    $Fail = '\\phpMussel\\Core\\Bzip2Decoder::looksLikeBzip2(\'Not bzip2 data\') || !\\phpMussel\\Core\\Bzip2Decoder::looksLikeBzip2(file_get_contents($TestsPath . \'bz_...';
}
if (isset($Fail)) {
    echo 'The bzip2 decompression didn\'t produce the expected results.' . ' (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(48);
}

// Test that damaged bzip2 data never causes errors (and never exceeds the limit).
mt_srand(17);
foreach (['bz_text.bz2' => 45, 'bz_multi.bz2' => 45, 'bz_virus.tar.bz2' => 300] as $File => $Tries) {
    $Original = file_get_contents($TestsPath . $File);
    $Length = strlen($Original);
    for ($Try = 0; $Try < $Tries; $Try++) {
        $Copy = $Original;
        if ($Try % 3 === 0) {
            $Copy = substr($Copy, 0, mt_rand(0, $Length));
        } else {
            for ($Flips = 0; $Flips < 1 + $Try % 4; $Flips++) {
                $Copy[mt_rand(0, $Length - 1)] = chr(mt_rand(0, 255));
            }
        }
        try {
            $Damaged = (new \phpMussel\Core\Bzip2Decoder(200000, microtime(true) + 5))->decode($Copy);
            if ($Try % 5 === 0) {
                (new \phpMussel\Core\CompressionHandler($Copy, 200000))->TryEverything();
            }
        } catch (\Throwable $Error) {
            echo 'The bzip2 decompression failed on damaged data: ' . $Error->getMessage() . PHP_EOL;
            exit(49);
        }
        if (strlen($Damaged) > 200000) {
            echo 'The bzip2 decompression exceeded its limit.' . PHP_EOL;
            exit(50);
        }
    }
}

// Test bzip2 within 7z archives and phars (the 7z archive has the same contents as 7z_plain.7z).
$PharBz = $Pharlike('PharHandler', 'phar_bz.phar');
$SevenBz = $SevenZip('7z_bzip2.7z');
if (
    $SevenBz !== [0, false, $Expect]
) {
    $Fail = '$SevenBz !== [0, false, $Expect]';
} elseif (
    $PharBz !== [0, false, [['.phar/stub.php', 47, 'ok'], ['plain.txt', 14, 'ok'], ['virus.txt', 653, 'ok'], ['text.txt', 30000, 'ok']]]
) {
    $Fail = '$PharBz !== [0, false, [[\'.phar/stub.php\', 47, \'ok\'], [\'plain.txt\', 14, \'ok\'], [\'virus.txt\', 653, \'ok\'], [\'text.txt\', 30000, \'ok\']]]';
}
if (isset($Fail)) {
    echo 'The bzip2 contents of a 7z archive or phar weren\'t read as expected.' . ' (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(51);
}

// Test scanning bzip2 files, and 7z archives and phars using it (what's inside is scanned).
$Found = [];
foreach (['bz_virus.bz2', 'bz_virus.tar.bz2', '7z_bzip2.7z', 'phar_bz.phar'] as $File) {
    $Scanner->scan($TestsPath . $File, 1);
    $Found[$File] = strpos(implode(' ', $Loader->ScanResultsText), 'phpMussel-Testfile.General.Standard') !== false;
}
if (in_array(false, $Found, true)) {
    echo 'The scanner didn\'t scan inside bzip2 files as expected.' . PHP_EOL;
    exit(52);
}

// Test the cabinet handler (stored and MSZIP folders, with and without reserved areas; the same contents were checked against libarchive when the fixtures were made).
$Cab = function (string $File, int $Entry = 0, int $Total = 0) use ($TestsPath): array {
    $Handler = new \phpMussel\Core\CabHandler(file_get_contents($TestsPath . $File), $Entry, $Total);
    $Found = [];
    while ($Handler->EntryNext()) {
        $Content = $Handler->EntryRead();
        $Found[] = [$Handler->EntryName(), $Handler->EntryActualSize(), substr(hash('sha256', $Content), 0, 12), $Handler->EntryCRC()];
    }
    return [$Handler->ErrorState, $Handler->Truncated, $Found];
};
$CabMszip = $Cab('cab_mszip.cab');
$CabReserve = $Cab('cab_reserve.cab');
$CabBomb = $Cab('cab_bomb.cab', 0, 1048576);
$CabBombFull = $Cab('cab_bomb.cab');
$CabCapped = $Cab('cab_mszip.cab', 1000);
$CabContinued = $Cab('cab_continued.cab');
$CabQuantum = $Cab('cab_quantum.cab');
if (
    $CabMszip !== [0, false, [
        ['docs/readme.txt', 70000, '0fe7d9a2f566', ''],
        ['docs/tiny.txt', 4, '8950abfda7b7', ''],
        ['virus.txt', 653, '8e39388e6e60', ''],
        ['data/random.bin', 1200, '7672a123b3cb', ''],
        ['plain.txt', 2500, '60782e56a910', ''],
        ['empty.txt', 0, 'e3b0c44298fc', '']
    ]]
) {
    $Fail = 'cab_mszip.cab';
} elseif (
    $CabReserve !== [0, false, [['r.txt', 3000, 'e0700b6ce757', ''], ['virus.txt', 653, '8e39388e6e60', '']]]
) {
    $Fail = 'cab_reserve.cab';
} elseif (
    $CabBombFull !== [0, false, [['zeros.bin', 3145728, 'bbd05cf6097a', '']]]
) {
    $Fail = 'cab_bomb.cab (unlimited)';
} elseif (
    $CabBomb[0] !== 0 || !$CabBomb[1] || $CabBomb[2][0][1] > 1048576
) {
    $Fail = 'cab_bomb.cab (limited)';
} elseif (
    !$CabCapped[1] || max(array_column($CabCapped[2], 1)) !== 1000
) {
    $Fail = 'cab_mszip.cab (entry limit)';
} elseif (
    !$CabContinued[1] || array_column($CabContinued[2], 1) !== [0, 0, 14]
) {
    $Fail = 'cab_continued.cab';
} elseif (
    !$CabQuantum[1] || array_column($CabQuantum[2], 1) !== [0, 8]
) {
    $Fail = 'cab_quantum.cab';
} elseif (
    (new \phpMussel\Core\CabHandler('Not a cabinet.'))->ErrorState !== 2
) {
    $Fail = 'not a cabinet';
}
if (isset($Fail)) {
    echo 'The cabinet handler didn\'t read the cabinets as expected. (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(53);
}

// Test that damaged cabinets never cause errors (every truncation and byte changes throughout, with limits applied).
mt_srand(19);
foreach (['cab_mszip.cab' => 700, 'cab_reserve.cab' => 758 + 300, 'cab_continued.cab' => 705 + 300] as $File => $Tries) {
    $Original = file_get_contents($TestsPath . $File);
    $Length = strlen($Original);
    for ($Try = 0; $Try < $Tries; $Try++) {
        $Copy = $Try < $Length ? substr($Original, 0, $Try) : $Original;
        if ($Try >= $Length || $Try % 4 === 3) {
            for ($Flips = 0; $Flips < 1 + $Try % 4; $Flips++) {
                $Copy[mt_rand(0, strlen($Copy) - 1)] = chr(mt_rand(0, 255));
            }
        }
        try {
            $Handler = new \phpMussel\Core\CabHandler($Copy, 100000, 1000000);
            $Sum = 0;
            while ($Handler->EntryNext()) {
                $Handler->EntryName();
                $Sum += strlen($Handler->EntryRead());
            }
        } catch (\Throwable $Error) {
            echo 'The cabinet handler failed on damaged data: ' . $Error->getMessage() . ' (' . $File . ', ' . $Try . ')' . PHP_EOL;
            exit(54);
        }
        if ($Sum > 1000000) {
            echo 'The cabinet handler exceeded its limit. (' . $File . ', ' . $Try . ')' . PHP_EOL;
            exit(55);
        }
    }
}

// Test scanning cabinets (what's inside is scanned).
$Found = [];
foreach (['cab_mszip.cab', 'cab_reserve.cab'] as $File) {
    $Scanner->scan($TestsPath . $File, 1);
    $Found[$File] = strpos(implode(' ', $Loader->ScanResultsText), 'phpMussel-Testfile.General.Standard') !== false;
}
if (in_array(false, $Found, true)) {
    echo 'The scanner didn\'t scan inside cabinets as expected. (' . implode(', ', array_keys(array_filter($Found, function ($Value) {
        return !$Value;
    }))) . ')' . PHP_EOL;
    exit(56);
}

// Test LZX compression in cabinets (verbatim, aligned offset and uncompressed blocks, three window sizes, E8 translation; the contents were checked against libarchive when the fixtures were made).
$CabLzx = $Cab('cab_lzx.cab');
$CabLzxBomb = $Cab('cab_lzx_bomb.cab');
$CabLzxBombLimited = $Cab('cab_lzx_bomb.cab', 0, 1048576);
$CabLzxCapped = $Cab('cab_lzx.cab', 1000);
if (
    $CabLzx !== [0, false, [
        ['docs/readme.txt', 70000, 'c98c7b9de408', ''],
        ['virus.txt', 653, '8e39388e6e60', ''],
        ['data/random.bin', 1200, 'b1a1a2b348cd', ''],
        ['plain.txt', 2500, '9ce5bfb3e749', ''],
        ['empty.txt', 0, 'e3b0c44298fc', ''],
        ['wide.bin', 74000, '27edc2b0b7ef', ''],
        ['code.bin', 60000, 'b3f260a1de70', '']
    ]]
) {
    $Fail = 'cab_lzx.cab';
} elseif (
    $CabLzxBomb !== [0, false, [['zeros.bin', 8388608, '2daeb1f36095', '']]]
) {
    $Fail = 'cab_lzx_bomb.cab (unlimited)';
} elseif (
    $CabLzxBombLimited[0] !== 0 || !$CabLzxBombLimited[1] || $CabLzxBombLimited[2][0][1] > 1048576
) {
    $Fail = 'cab_lzx_bomb.cab (limited)';
} elseif (
    !$CabLzxCapped[1] || max(array_column($CabLzxCapped[2], 1)) !== 1000
) {
    $Fail = 'cab_lzx.cab (entry limit)';
}
foreach (['m15', 'm21'] as $Window) {
    if (!isset($Fail) && $Cab('cab_lzx_makecab_' . $Window . '.cab') !== [0, false, [['general_standard_testfile.txt', 653, '8e39388e6e60', '']]]) {
        $Fail = 'cab_lzx_makecab_' . $Window . '.cab (made by makecab)';
    }
}
if (isset($Fail)) {
    echo 'The cabinet handler didn\'t read the LZX cabinets as expected. (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(57);
}
unset($Fail);

// Test that damaged LZX cabinets never cause errors (truncations and byte changes throughout, with limits applied).
mt_srand(23);
$Original = file_get_contents($TestsPath . 'cab_lzx.cab');
$Length = strlen($Original);
for ($Try = 0; $Try < 400; $Try++) {
    $Copy = $Try % 5 === 4 ? substr($Original, 0, mt_rand(0, $Length)) : $Original;
    if ($Try % 5 !== 4) {
        for ($Flips = 0; $Flips < 1 + $Try % 4; $Flips++) {
            $Copy[mt_rand(0, $Try % 3 === 0 ? 400 : $Length - 1)] = chr(mt_rand(0, 255));
        }
    }
    try {
        $Handler = new \phpMussel\Core\CabHandler($Copy, 100000, 1000000);
        $Sum = 0;
        while ($Handler->EntryNext()) {
            $Handler->EntryName();
            $Sum += strlen($Handler->EntryRead());
        }
    } catch (\Throwable $Error) {
        echo 'The cabinet handler failed on damaged LZX data: ' . $Error->getMessage() . ' (' . $Try . ')' . PHP_EOL;
        exit(58);
    }
    if ($Sum > 1000000) {
        echo 'The cabinet handler exceeded its limit on damaged LZX data. (' . $Try . ')' . PHP_EOL;
        exit(59);
    }
}

// Test scanning inside LZX cabinets.
$Scanner->scan($TestsPath . 'cab_lzx.cab', 1);
if (strpos(implode(' ', $Loader->ScanResultsText), 'phpMussel-Testfile.General.Standard') === false) {
    echo 'The scanner didn\'t scan inside LZX cabinets as expected.' . PHP_EOL;
    exit(60);
}

// Test the ISO 9660 handler (fixtures: iso_rr.iso was made by libarchive's writer, with Joliet and Rock Ridge; the others were made by hand, so that things which mastering tools don't produce could be tested).
$Iso = function (string $File, int $Entry = 0, int $Total = 0) use ($TestsPath): array {
    $Handler = new \phpMussel\Core\IsoHandler(file_get_contents($TestsPath . $File), $Entry, $Total);
    $Found = [];
    while ($Handler->EntryNext()) {
        $Content = $Handler->EntryRead();
        $Name = $Handler->EntryName();
        $Found[isset($Found[$Name]) ? $Name . ' (listed twice)' : $Name] = [$Handler->EntryActualSize(), substr(hash('sha256', $Content), 0, 12), $Handler->EntryCRC()];
    }
    ksort($Found);
    return [$Handler->ErrorState, $Handler->Truncated, $Found];
};
$IsoOverlap = $Iso('iso_overlap.iso');
$IsoOverlapLimited = $Iso('iso_overlap.iso', 0, 1000000);
$IsoLoop = $Iso('iso_loop.iso');
$IsoZiBomb = $Iso('iso_zibomb.iso');
$IsoZiBombLimited = $Iso('iso_zibomb.iso', 100000, 1000000);
$IsoExpect = [
    'iso_rr.iso' => [
        'docs/sub/deep/a_very_long_name_that_exceeds_the_iso_limits_for_sure.bin' => [3000, '7b64cba485d7', ''],
        'docs/virus.txt' => [653, '8e39388e6e60', ''],
        'empty.txt' => [0, 'e3b0c44298fc', ''],
        'readme.txt' => [70000, '93e8eace804c', ''],
        "u\u{00fc}n\u{00ef}code_\u{65e5}\u{672c}.txt" => [100, '49a467d22f4d', '']
    ],
    'iso_plain.iso' => ['DIR/VIRUS.TXT' => [653, '8e39388e6e60', ''], 'README.TXT' => [5000, '9475cf480680', '']],
    'iso_hidden.iso' => [
        'A.TXT' => [3000, '961cc30fc9ba', ''],
        'ONLYPRI.TXT' => [653, '8e39388e6e60', ''],
        'onlyjol.txt' => [1500, '25678f06b9af', '']
    ],
    'iso_multi.iso' => [
        'BIG.BIN' => [6000, 'b1e81e69651c', ''],
        'XA.TXT' => [900, 'fb360a6f9c21', ''],
        'a_Long_Case_Sensitive_Name.TXT' => [10, '84d89877f0d4', '']
    ],
    'iso_raw.iso' => ['RAW.TXT' => [5000, '9612bb76667f', ''], 'VIRUS.TXT' => [653, '8e39388e6e60', '']],
    'iso_zisofs.iso' => [
        'small.txt' => [4, '8950abfda7b7', ''],
        'virus.txt' => [653, '8e39388e6e60', ''],
        'zdoc.txt' => [100000, '5f6e4d33b2b9', ''],
        'zero.bin' => [70536, 'ca0620c5aa7e', '']
    ],
    'iso_zivirus.iso' => ['virus.txt' => [653, '8e39388e6e60', '']]
];
foreach ($IsoExpect as $File => $Expected) {
    ksort($Expected);
    if ($Iso($File) !== [0, false, $Expected]) {
        $Fail = $File;
        break;
    }
}
if (!isset($Fail)) {
    $Handler = new \phpMussel\Core\IsoHandler(file_get_contents($TestsPath . 'iso_zisofs.iso'));
    while ($Handler->EntryNext()) {
        if ($Handler->EntryName() === 'zdoc.txt' && $Handler->EntryCompressedSize() >= 50000) {
            $Fail = 'iso_zisofs.iso (not compressed)';
        }
    }
}
if (isset($Fail)) {
    // Do nothing.
} elseif (count($IsoOverlap[2]) !== 201 || $IsoOverlap[1]) {
    $Fail = 'iso_overlap.iso (unlimited)';
} elseif (
    $IsoOverlapLimited[0] !== 0 || !$IsoOverlapLimited[1] || array_sum(array_column($IsoOverlapLimited[2], 0)) > 1000000
) {
    $Fail = 'iso_overlap.iso (limited)';
} elseif (array_keys($IsoLoop[2]) !== ['F.TXT']) {
    $Fail = 'iso_loop.iso';
} elseif (
    $IsoZiBomb !== [0, true, ['lie.bin' => [0, 'e3b0c44298fc', ''], 'zeros.bin' => [33554432, '83ee47245398', '']]]
) {
    $Fail = 'iso_zibomb.iso (unlimited)';
} elseif (
    !$IsoZiBombLimited[1] || max(array_column($IsoZiBombLimited[2], 0)) > 100000 || array_sum(array_column($IsoZiBombLimited[2], 0)) > 1000000
) {
    $Fail = 'iso_zibomb.iso (limited)';
} elseif (
    (new \phpMussel\Core\IsoHandler('Not an image.'))->ErrorState !== 2 ||
    \phpMussel\Core\IsoHandler::mightBe(str_repeat("\0", 40000))
) {
    $Fail = 'not an image';
}
if (isset($Fail)) {
    echo 'The ISO handler didn\'t read the images as expected. (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(61);
}
unset($Fail);

// Test that damaged images never cause errors (truncations and byte changes, concentrated where the headers are, with limits applied).
mt_srand(29);
foreach (['iso_hidden.iso', 'iso_multi.iso', 'iso_raw.iso', 'iso_loop.iso', 'iso_zisofs.iso', 'iso_zivirus.iso'] as $File) {
    $Original = file_get_contents($TestsPath . $File);
    $Length = strlen($Original);
    for ($Try = 0; $Try < 250; $Try++) {
        $Copy = $Try % 5 === 4 ? substr($Original, 0, mt_rand(0, $Length)) : $Original;
        if ($Try % 5 !== 4) {
            for ($Flips = 0; $Flips < 1 + $Try % 4; $Flips++) {
                $Copy[mt_rand(0, $Try % 2 === 0 ? min($Length - 1, 24 * 2352) : $Length - 1)] = chr(mt_rand(0, 255));
            }
        }
        try {
            $Handler = new \phpMussel\Core\IsoHandler($Copy, 100000, 1000000);
            $Sum = 0;
            while ($Handler->EntryNext()) {
                $Handler->EntryName();
                $Sum += strlen($Handler->EntryRead());
            }
        } catch (\Throwable $Error) {
            echo 'The ISO handler failed on damaged data: ' . $Error->getMessage() . ' (' . $File . ', ' . $Try . ')' . PHP_EOL;
            exit(62);
        }
        if ($Sum > 1000000) {
            echo 'The ISO handler exceeded its limit. (' . $File . ', ' . $Try . ')' . PHP_EOL;
            exit(63);
        }
    }
}

// Test scanning inside ISO images (iso_hidden.iso has the test file in the primary tree only, where the Joliet tree doesn't list it).
$Found = [];
foreach (['iso_rr.iso' => true, 'iso_plain.iso' => true, 'iso_hidden.iso' => true, 'iso_raw.iso' => true, 'iso_zivirus.iso' => true] as $File => $Expected) {
    $Scanner->scan($TestsPath . $File, 1);
    $Found[$File] = (strpos(implode(' ', $Loader->ScanResultsText), 'phpMussel-Testfile.General.Standard') !== false) === $Expected;
}
if (in_array(false, $Found, true)) {
    echo 'The scanner didn\'t scan inside ISO images as expected. (' . implode(', ', array_keys(array_filter($Found, function ($Value) {
        return !$Value;
    }))) . ')' . PHP_EOL;
    exit(64);
}

// Test LZW decompression (the Unix "compress" utility's format; the block mode fixtures were checked against libarchive when they were made): code widths, dictionary resets, limits, and truncation.
$LzwText = '28ff20df5bd858cc2a453145f35cae29434905a6c8030fa8bc27e7c6fb551c25';
$Lzw = function (string $File, int $Max = 0) use ($TestsPath): array {
    $Handler = new \phpMussel\Core\CompressionHandler(file_get_contents($TestsPath . $File), $Max);
    $Same = $Handler->TryEverything();
    return [hash('sha256', $Handler->Data), $Handler->Truncated, $Same, strlen($Handler->Data)];
};
$LzwBomb = $Lzw('z_bomb.Z', 1048576);
$LzwFull = (new \phpMussel\Core\LzwDecoder(1073741824))->decode(file_get_contents($TestsPath . 'z_text.Z'));
$LzwCutDecoder = new \phpMussel\Core\LzwDecoder(1073741824);
$LzwCut = $LzwCutDecoder->decode(substr(file_get_contents($TestsPath . 'z_text.Z'), 0, 5001));
$LzwLate = new \phpMussel\Core\LzwDecoder(1073741824, microtime(true) - 1);
$LzwLate->decode(file_get_contents($TestsPath . 'z_bomb.Z'));
foreach (['z_text.Z', 'z_clear.Z', 'z_nob.Z'] as $File) {
    if ($Lzw($File) !== [$LzwText, false, false, 92389]) {
        $Fail = $File;
        break;
    }
}
if (isset($Fail)) {
    // Do nothing.
} elseif (
    $Lzw('z_virus.Z')[0] !== $ZstdVirus || $Lzw('z_virus.Z')[3] !== 653
) {
    $Fail = 'z_virus.Z';
} elseif (
    $Lzw('z_virus.tar.Z')[3] !== 10240
) {
    $Fail = 'z_virus.tar.Z';
} elseif (
    $Lzw('z_bomb.Z') !== ['2daeb1f36095b44b318410b3f4e8b5d989dcc7bb023d1426c492dab0a3053e74', false, false, 8388608]
) {
    $Fail = 'z_bomb.Z (unlimited)';
} elseif (
    $LzwBomb[3] > 1048576 || !$LzwBomb[1] || $LzwBomb[2]
) {
    $Fail = 'z_bomb.Z (limited)';
} elseif (
    $LzwCutDecoder->Corrupt || strlen($LzwCut) < 1000 || strlen($LzwCut) >= strlen($LzwFull) || strpos($LzwFull, $LzwCut) !== 0
) {
    $Fail = 'cut short';
} elseif (
    !$LzwLate->Truncated
) {
    $Fail = 'deadline';
} elseif (
    \phpMussel\Core\LzwDecoder::looksLikeCompress('Not compress data') || !\phpMussel\Core\LzwDecoder::looksLikeCompress("\x1F\x9D\x90\0")
    || \phpMussel\Core\LzwDecoder::looksLikeCompress("\x1F\x9D\x88\0") || \phpMussel\Core\LzwDecoder::looksLikeCompress("\x1F\x9D\x90")
) {
    $Fail = 'looksLikeCompress';
}
if (isset($Fail)) {
    echo 'The LZW decompression didn\'t produce the expected results. (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(65);
}

// Test that damaged LZW data never causes errors (and never exceeds the limit).
mt_srand(31);
foreach (['z_text.Z', 'z_clear.Z', 'z_nob.Z', 'z_virus.tar.Z'] as $File) {
    $Original = file_get_contents($TestsPath . $File);
    $Length = strlen($Original);
    for ($Try = 0; $Try < 200; $Try++) {
        $Copy = $Original;
        if ($Try % 3 === 0) {
            $Copy = substr($Copy, 0, mt_rand(0, $Length));
        } else {
            for ($Flips = 0; $Flips < 1 + $Try % 5; $Flips++) {
                $Copy[mt_rand(0, $Length - 1)] = chr(mt_rand(0, 255));
            }
        }
        try {
            $Damaged = (new \phpMussel\Core\LzwDecoder(200000, microtime(true) + 5))->decode($Copy);
            (new \phpMussel\Core\CompressionHandler($Copy, 200000))->TryEverything();
        } catch (\Throwable $Error) {
            echo 'The LZW decompression failed on damaged data: ' . $Error->getMessage() . ' (' . $File . ', ' . $Try . ')' . PHP_EOL;
            exit(66);
        }
        if (strlen($Damaged) > 200000) {
            echo 'The LZW decompression exceeded its limit.' . PHP_EOL;
            exit(67);
        }
    }
}

// Test scanning compress files (what's inside is scanned).
$Found = [];
foreach (['z_virus.Z', 'z_virus.tar.Z'] as $File) {
    $Scanner->scan($TestsPath . $File, 1);
    $Found[$File] = strpos(implode(' ', $Loader->ScanResultsText), 'phpMussel-Testfile.General.Standard') !== false;
}
if (in_array(false, $Found, true)) {
    echo 'The scanner didn\'t scan inside compress files as expected.' . PHP_EOL;
    exit(68);
}
unset($Fail);

// Test the LHA handler (header levels 0 to 3; the contents of all but lha_lh4.lzh were checked against libarchive when the fixtures were made, which doesn't support the "-lh4-" method).
$Lha = function (string $File, int $Entry = 0, int $Total = 0) use ($TestsPath): array {
    $Handler = new \phpMussel\Core\LhaHandler(file_get_contents($TestsPath . $File), $Entry, $Total);
    $Found = [];
    while ($Handler->EntryNext()) {
        $Content = $Handler->EntryRead();
        $Found[] = [$Handler->EntryName(), $Handler->EntryActualSize(), substr(hash('sha256', $Content), 0, 12), $Handler->EntryCRC()];
    }
    return [$Handler->ErrorState, $Handler->Truncated, $Found];
};
$LhaFiles = [
    ['readme.txt', 108232, 'f1faa0cb65ca', ''],
    ['docs/virus.txt', 653, '8e39388e6e60', ''],
    ['data/random.bin', 3000, '1ef6cb2de867', ''],
    ['empty.txt', 0, 'e3b0c44298fc', '']
];
foreach (['lha_l0.lzh', 'lha_l1.lzh', 'lha_l2.lzh', 'lha_l3.lzh'] as $File) {
    if ($Lha($File) !== [0, false, $LhaFiles]) {
        $Fail = $File;
        break;
    }
}
$LhaBomb = $Lha('lha_bomb.lzh', 0, 1048576);
$LhaCapped = $Lha('lha_l1.lzh', 1000);
if (isset($Fail)) {
    // Do nothing.
} elseif ($Lha('lha_lh4.lzh') !== [0, false, [['readme.txt', 108232, 'f1faa0cb65ca', ''], ['virus.txt', 653, '8e39388e6e60', '']]]) {
    $Fail = 'lha_lh4.lzh';
} elseif ($Lha('lha_bomb.lzh') !== [0, false, [['zeros.bin', 8388608, '2daeb1f36095', '']]]) {
    $Fail = 'lha_bomb.lzh (unlimited)';
} elseif ($LhaBomb[0] !== 0 || !$LhaBomb[1] || $LhaBomb[2][0][1] > 1048576) {
    $Fail = 'lha_bomb.lzh (limited)';
} elseif (!$LhaCapped[1] || max(array_column($LhaCapped[2], 1)) > 1000) {
    $Fail = 'lha_l1.lzh (entry limit)';
} elseif ($Lha('lha_old.lzh') !== [0, true, [['after.txt', 653, '8e39388e6e60', '']]]) {
    $Fail = 'lha_old.lzh';
} elseif (
    (new \phpMussel\Core\LhaHandler('Not an archive.'))->ErrorState !== 2 || \phpMussel\Core\LhaHandler::mightBe(str_repeat("\0", 100))
) {
    $Fail = 'not an archive';
}
if (isset($Fail)) {
    echo 'The LHA handler didn\'t read the archives as expected. (failed check: ' . $Fail . ')' . PHP_EOL;
    exit(69);
}
unset($Fail);

// Test that damaged LHA archives never cause errors (truncations and byte changes throughout, concentrated on the headers, with limits applied).
mt_srand(37);
foreach (['lha_l0.lzh', 'lha_l1.lzh', 'lha_l2.lzh', 'lha_l3.lzh', 'lha_lh4.lzh'] as $File) {
    $Original = file_get_contents($TestsPath . $File);
    $Length = strlen($Original);
    for ($Try = 0; $Try < 150; $Try++) {
        $Copy = $Try % 5 === 4 ? substr($Original, 0, mt_rand(0, $Length)) : $Original;
        if ($Try % 5 !== 4) {
            for ($Flips = 0; $Flips < 1 + $Try % 4; $Flips++) {
                $Copy[mt_rand(0, $Try % 2 === 0 ? 200 : $Length - 1)] = chr(mt_rand(0, 255));
            }
        }
        try {
            $Handler = new \phpMussel\Core\LhaHandler($Copy, 100000, 1000000);
            $Sum = 0;
            while ($Handler->EntryNext()) {
                $Handler->EntryName();
                $Sum += strlen($Handler->EntryRead());
            }
        } catch (\Throwable $Error) {
            echo 'The LHA handler failed on damaged data: ' . $Error->getMessage() . ' (' . $File . ', ' . $Try . ')' . PHP_EOL;
            exit(70);
        }
        if ($Sum > 1000000) {
            echo 'The LHA handler exceeded its limit. (' . $File . ', ' . $Try . ')' . PHP_EOL;
            exit(71);
        }
    }
}

// Test scanning inside LHA archives.
$Found = [];
foreach (['lha_l0.lzh', 'lha_l1.lzh', 'lha_l2.lzh', 'lha_l3.lzh', 'lha_lh4.lzh', 'lha_old.lzh'] as $File) {
    $Scanner->scan($TestsPath . $File, 1);
    $Found[$File] = strpos(implode(' ', $Loader->ScanResultsText), 'phpMussel-Testfile.General.Standard') !== false;
}
if (in_array(false, $Found, true)) {
    echo 'The scanner didn\'t scan inside LHA archives as expected. (' . implode(', ', array_keys(array_filter($Found, function ($Value) {
        return !$Value;
    }))) . ')' . PHP_EOL;
    exit(72);
}

// Test the tar handler against the formats that tar implementations write.
$TarList = function (string $File, int $Cap = 0) use ($TestsPath): array {
    $Handler = new \phpMussel\Core\TarHandler(file_get_contents($TestsPath . $File));
    $Out = [$Handler->ErrorState];
    while ($Handler->EntryNext()) {
        $Out[] = [$Handler->EntryName(), $Handler->EntryActualSize(), $Handler->EntryIsDirectory(), strlen($Handler->EntryRead())];
    }
    $Out[] = $Handler->Truncated;
    return $Out;
};
$Long = str_repeat('n', 130) . '.txt';
$TarExpect = [
    'tar_gnu.tar' => [0, ['link', 0, false, 0], ['dir/', 0, true, 0], ['dir/inner.txt', 653, false, 653], [$Long, 653, false, 653], false],
    'tar_pax.tar' => [0, ['dir/', 0, true, 0], ['dir/inner.txt', 653, false, 653], [$Long, 653, false, 653], false],
    'tar_v7.tar' => [0, ['dir/', 0, true, 0], ['dir/inner.txt', 653, false, 653], false],
    'tar_prefix.tar' => [0, ['some/long/dir/payload.txt', 653, false, 653], false],
    'tar_base256.tar' => [0, ['payload.txt', 653, false, 653], false],
    'tar_truncated.tar' => [0, ['payload.txt', 653, false, 653], true],
    'tar_after_eof.tar' => [0, ['a.txt', 5, false, 5], ['hidden.txt', 653, false, 653], false],
];
foreach ($TarExpect as $File => $Expect) {
    if ($TarList($File) !== $Expect) {
        echo 'The tar handler didn\'t list ' . $File . ' as expected.' . PHP_EOL;
        exit(73);
    }
}
if (
    (new \phpMussel\Core\TarHandler('Not a tar file.'))->ErrorState !== 2 ||
    (new \phpMussel\Core\TarHandler(str_repeat("\0", 2048)))->ErrorState !== 2 ||
    (new \phpMussel\Core\TarHandler(str_repeat('A', 2048)))->ErrorState !== 2
) {
    echo 'The tar handler accepted data which isn\'t a tar archive.' . PHP_EOL;
    exit(74);
}

// Damaged tar archives mustn't break the handler or make it expose more than there is.
mt_srand(1234);
foreach (array_keys($TarExpect) as $File) {
    $Data = file_get_contents($TestsPath . $File);
    $Length = strlen($Data);
    for ($Try = 0; $Try < 150; $Try++) {
        $Copy = $Data;
        for ($Flips = 0; $Flips < 1 + $Try % 4; $Flips++) {
            $Copy[mt_rand(0, $Try % 2 === 0 ? 600 : $Length - 1)] = chr(mt_rand(0, 255));
        }
        if ($Try % 3 === 0) {
            $Copy = substr($Copy, 0, mt_rand(0, $Length));
        }
        try {
            $Handler = new \phpMussel\Core\TarHandler($Copy);
            $Sum = 0;
            $Count = 0;
            while ($Handler->ErrorState === 0 && $Handler->EntryNext()) {
                $Handler->EntryName();
                $Handler->EntryIsDirectory();
                $Sum += strlen($Handler->EntryRead());
                if (strlen($Handler->EntryRead()) !== $Handler->EntryActualSize() || ++$Count > 100) {
                    throw new \Exception('size or count mismatch');
                }
            }
        } catch (\Throwable $Error) {
            echo 'The tar handler failed on damaged data: ' . $Error->getMessage() . ' (' . $File . ', ' . $Try . ')' . PHP_EOL;
            exit(75);
        }
        if ($Sum > strlen($Copy)) {
            echo 'The tar handler exposed more than the archive holds. (' . $File . ', ' . $Try . ')' . PHP_EOL;
            exit(76);
        }
    }
}

// Test the zip handler (including its limits).
$ZipList = function (string $File, int $Entry = 0, int $Total = 0) use ($TestsPath): array {
    $Handler = new \phpMussel\Core\ZipHandler($TestsPath . $File, $Entry, $Total);
    $Out = [$Handler->ErrorState];
    while ($Handler->ErrorState === 0 && $Handler->EntryNext()) {
        $Content = $Handler->EntryRead($Handler->EntryActualSize());
        $Out[] = [$Handler->EntryName(), $Handler->EntryActualSize(), $Handler->EntryIsDirectory(), strlen($Content), $Handler->EntryCRC() === '' || $Handler->EntryCRC() === ltrim(hash('crc32b', $Content), '0') || hash('crc32b', $Content) === str_pad($Handler->EntryCRC(), 8, '0', STR_PAD_LEFT)];
    }
    $Out[] = $Handler->Truncated;
    return $Out;
};
if ($ZipList('zip_basic.zip') !== [0, ['payload.txt', 653, false, 653, true], ['dir/', 0, true, 0, true], ['empty.txt', 0, false, 0, true], ['dir/two.txt', 5, false, 5, true], false]) {
    echo 'The zip handler didn\'t list zip_basic.zip as expected.' . PHP_EOL;
    exit(77);
}
$Bomb = $ZipList('zip_bomb.zip', 1048576, 4194304);
if (
    $Bomb[0] !== 0 || count($Bomb) !== 3 || $Bomb[1][1] > 1048576 || $Bomb[1][1] !== $Bomb[1][3] ||
    $Bomb[1][4] !== true || $Bomb[2] !== true
) {
    echo 'The zip handler didn\'t limit the zip bomb as expected.' . PHP_EOL;
    exit(78);
}
if ((new \phpMussel\Core\ZipHandler($TestsPath . 'hello_missing.zip'))->ErrorState !== 2) {
    echo 'The zip handler accepted a file that doesn\'t exist.' . PHP_EOL;
    exit(79);
}

// Test scanning inside tar and zip archives.
$Found = [];
foreach (array_keys($TarExpect) as $File) {
    $Scanner->scan($TestsPath . $File, 1);
    $Found[$File] = strpos(implode(' ', $Loader->ScanResultsText), 'phpMussel-Testfile.General.Standard') !== false;
}
foreach (['zip_basic.zip'] as $File) {
    $Scanner->scan($TestsPath . $File, 1);
    $Found[$File] = strpos(implode(' ', $Loader->ScanResultsText), 'phpMussel-Testfile.General.Standard') !== false;
}
if (in_array(false, $Found, true)) {
    echo 'The scanner didn\'t scan inside tar or zip archives as expected. (' . implode(', ', array_keys(array_filter($Found, function ($Value) {
        return !$Value;
    }))) . ')' . PHP_EOL;
    exit(80);
}
$Scanner->scan($TestsPath . 'zip_bomb.zip', 1);

// A V7 tar archive (which has no magic number) is recognised without help from its file name.
$V7Copy = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'phpmussel_tar_v7_test.bin';
copy($TestsPath . 'tar_v7_gz.tar', $V7Copy);
$Scanner->scan($V7Copy, 1);
unlink($V7Copy);
if (strpos(implode(' ', $Loader->ScanResultsText), 'phpMussel-Testfile.General.Standard') === false) {
    echo 'The scanner didn\'t recognise a V7 tar archive without its file extension.' . PHP_EOL;
    exit(81);
}

// Test archive and Office document chameleon attack detection (the content of each file must start like the format its extension claims).
$ChameleonScan = function (string $Name, string $Content) use ($Scanner, $Loader): string {
    $Path = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'phpmussel_chameleon_' . getmypid();
    if (!is_dir($Path)) {
        mkdir($Path);
    }
    file_put_contents($Path . DIRECTORY_SEPARATOR . $Name, $Content);
    $Scanner->scan($Path . DIRECTORY_SEPARATOR . $Name, 1);
    unlink($Path . DIRECTORY_SEPARATOR . $Name);
    return implode(' ', $Loader->ScanResultsText);
};
$NotAnything = 'This is only some text, which is not any kind of archive, compressed file or document at all.';
$ChameleonArchives = [
    'zip' => ['Zip', "PK\x03\x04"], 'zipx' => ['Zip', "PK\x03\x04"], 'jar' => ['Zip', "PK\x03\x04"], 'war' => ['Zip', "PK\x03\x04"],
    'ear' => ['Zip', "PK\x03\x04"], 'apk' => ['Zip', "PK\x03\x04"], 'aar' => ['Zip', "PK\x03\x04"],
    'rar' => ['Rar', "Rar!\x1A\x07\x00"], 'gz' => ['Gzip', "\x1F\x8B\x08\x00"], 'tgz' => ['Gzip', "\x1F\x8B\x08\x00"],
    'bz2' => ['Bzip2', "BZh9"], 'tbz' => ['Bzip2', "BZh9"], 'tbz2' => ['Bzip2', "BZh9"],
    '7z' => ['7z', "7z\xBC\xAF\x27\x1C\x00\x04"], 'xz' => ['Xz', "\xFD7zXZ\x00\x00"], 'txz' => ['Xz', "\xFD7zXZ\x00\x00"],
    'zst' => ['Zstandard', "\x28\xB5\x2F\xFD"], 'tzst' => ['Zstandard', "\x28\xB5\x2F\xFD"],
    'lz4' => ['Lz4', "\x04\x22\x4D\x18"], 'lz' => ['Lzip', "LZIP\x01"], 'cab' => ['Cab', "MSCF\x00\x00\x00\x00"],
    'ar' => ['Ar', "!<arch>\n"], 'deb' => ['Ar', "!<arch>\n"],
    'lzh' => ['Lha', "\x00\x00-lh5-"], 'lha' => ['Lha', "\x00\x00-lz4-"],
];
foreach ($ChameleonArchives as $Extension => [$Label, $Magic]) {
    $Name = 'chameleon.' . $Extension;
    if (
        strpos($ChameleonScan($Name, $NotAnything), $Label . ' chameleon attack detected') === false ||
        strpos($ChameleonScan($Name, $Magic . str_repeat("\x00", 64)), 'chameleon attack detected') !== false
    ) {
        echo 'Archive chameleon attack detection didn\'t work as expected. (failed check: ' . $Extension . ')' . PHP_EOL;
        exit(85);
    }
}
$Fixtures = array_merge(
    glob($TestsPath . '*.{7z,xz,zst,cab,lzh,deb,bz2,gz,zip}', GLOB_BRACE) ?: [],
    glob($TestsPath . 'samples' . DIRECTORY_SEPARATOR . '*.{gz,zip}', GLOB_BRACE) ?: []
);
if (count($Fixtures) < 40) {
    echo 'Fewer archive fixtures than expected were found for the archive chameleon attack detection tests.' . PHP_EOL;
    exit(86);
}
foreach ($Fixtures as $Fixture) {
    if (strpos($Fixture, 'bomb') !== false || strpos($Fixture, 'signatures.zip') !== false) {
        continue;
    }
    $Content = file_get_contents($Fixture);
    if (strpos($ChameleonScan(basename($Fixture), $Content), 'chameleon attack detected') !== false) {
        echo 'Archive chameleon attack detection flagged a real archive. (failed check: ' . basename($Fixture) . ')' . PHP_EOL;
        exit(86);
    }
}
$Ole = file_get_contents($TestsPath . 'ole_encrypted.ole');
$Zip = "PK\x03\x04" . str_repeat("\x00", 64);
$OfficeChecks = [
    /** [Extension, content, whether it should be flagged] */
    ['doc', $NotAnything, true], ['doc', $Ole, false], ['xls', $Zip, true], ['xlt', $NotAnything, true], ['pot', $Ole, false],
    ['docx', $NotAnything, true], ['xlsx', $NotAnything, true], ['pptx', $NotAnything, true], ['docm', $NotAnything, true], ['xlsb', $NotAnything, true],
    ['docx', $Zip, false], ['xlsx', $Zip, false], ['pptm', $Zip, false],
    ['docx', $Ole, false], ['xlsx', $Ole, false],
    ['odt', $NotAnything, true], ['ods', $NotAnything, true], ['odp', $NotAnything, true], ['odt', $Zip, false], ['odt', $Ole, true],
];
foreach ($OfficeChecks as [$Extension, $Content, $Flagged]) {
    if ((strpos($ChameleonScan('office.' . $Extension, $Content), 'Office chameleon attack detected') !== false) !== $Flagged) {
        echo 'Office document chameleon attack detection didn\'t work as expected. (failed check: ' . $Extension . ', ' . ($Flagged ? 'flagged' : 'not flagged') . ')' . PHP_EOL;
        exit(87);
    }
}
$Original = $Loader->Configuration['files']['chameleon_to_archive'];
$Loader->Configuration['files']['chameleon_to_archive'] = false;
/** (Using content which hasn't been scanned already, because results are cached.) */
$Disabled = strpos($ChameleonScan('chameleon.7z', $NotAnything . ' (Not cached.)'), 'chameleon attack detected') !== false;
$Loader->Configuration['files']['chameleon_to_archive'] = $Original;
if ($Disabled) {
    echo 'Archive chameleon attack detection ignored its configuration.' . PHP_EOL;
    exit(88);
}
@rmdir(sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'phpmussel_chameleon_' . getmypid());

// Scanning a directory containing archives (so that the archives are at a depth greater than zero) mustn't cause any PHP errors.
$QuineDirectory = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'phpmussel_quine_' . getmypid();
if (!is_dir($QuineDirectory)) {
    mkdir($QuineDirectory);
}
foreach (['zip_basic.zip', 'tar_gnu.tar', '7z_plain.7z'] as $QuineFile) {
    copy($TestsPath . $QuineFile, $QuineDirectory . DIRECTORY_SEPARATOR . $QuineFile);
}
$QuineErrors = [];
set_error_handler(function ($Number, $Message, $File, $Line) use (&$QuineErrors) {
    $QuineErrors[] = $Message . ' (' . basename($File) . ':' . $Line . ')';
    return true;
});
$Scanner->scan($QuineDirectory, 1);
restore_error_handler();
foreach (['zip_basic.zip', 'tar_gnu.tar', '7z_plain.7z'] as $QuineFile) {
    unlink($QuineDirectory . DIRECTORY_SEPARATOR . $QuineFile);
}
rmdir($QuineDirectory);
if ($QuineErrors !== []) {
    echo 'Scanning a directory containing archives caused PHP errors: ' . implode('; ', array_unique($QuineErrors)) . PHP_EOL;
    exit(89);
}

// To work correctly, these tests require PCRE2 (PHP 7.3 and onward). PHP 7.2 and earlier use the older PCRE.
if (\PHP_VERSION_ID >= 70300) {
    // Signatures containing unexpected data mustn't cause PHP errors, and regular expression signatures too large to compile must still work.
    $SafeguardDirectory = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'phpmussel_safeguard_' . getmypid() . DIRECTORY_SEPARATOR;
    mkdir($SafeguardDirectory);
    mkdir($SafeguardDirectory . 'sigs');
    $SafeguardSigs = "phpMussel@\n" . implode("\n", [
        /** Real signatures (taken from the ClamAV-derived set) which exceed PCRE's compiled size limit when written naively. */
        "\x1a \x17\x12Safeguard-Big1:" . bin2hex('Sentinel start ') . '(?:..){11060,}' . bin2hex(' sentinel end'),
        "\x1a \x15\x12Safeguard-Big2:" . bin2hex('Alpha') . '(?:..){400,500}' . bin2hex('Beta') . '(?:..){18000,}' . bin2hex('Gamma') . '(?:..){4400,}' . bin2hex('Delta'),
        /** Offsets written in a form that other scanners use ("offset,maximum shift"). */
        "\x1a\x30\x10\x10Safeguard-Offset1:" . bin2hex('offsettest1') . ':SL+0,4000:*',
        "\x1a\x30\x10\x10Safeguard-Offset2:" . bin2hex('offsettest2') . ':S0+0,30:*',
        "\x1a\x30\x10\x10Safeguard-Offset3:" . bin2hex('offsettest3') . ':0,100:*',
    ]) . "\n";
    file_put_contents($SafeguardDirectory . 'sigs' . DIRECTORY_SEPARATOR . 'phpmussel_regex.db', $SafeguardSigs);
    $SafeguardLoader = new \phpMussel\Core\Loader($Config, '', '', $SafeguardDirectory . 'sigs' . DIRECTORY_SEPARATOR);
    $SafeguardLoader->Configuration['signatures']['active'] = 'phpmussel_regex.db';
    $SafeguardScanner = new \phpMussel\Core\Scanner($SafeguardLoader);
    $SafeguardErrors = [];
    set_error_handler(function ($Number, $Message, $File, $Line) use (&$SafeguardErrors) {
        $SafeguardErrors[] = $Message . ' (' . basename($File) . ':' . $Line . ')';
        return true;
    });
    $SafeguardScan = function (string $Name, string $Content) use ($SafeguardScanner, $SafeguardLoader, $SafeguardDirectory): string {
        $Path = $SafeguardDirectory . $Name;
        file_put_contents($Path, $Content);
        $SafeguardScanner->scan($Path, 1);
        unlink($Path);
        return implode(' ', $SafeguardLoader->ScanResultsText);
    };
    $SafeguardChecks = [
        /** [Content, name, expected detection (or empty for none)] */
        ['Sentinel start ' . str_repeat('ab', 12000) . ' sentinel end', 'big1_hit.txt', 'Safeguard-Big1'],
        ['Sentinel start ' . str_repeat('ab', 12000), 'big1_miss.txt', ''],
        ['Alpha' . str_repeat('x', 450) . 'Beta' . str_repeat('y', 20000) . 'Gamma' . str_repeat('z', 9000) . 'Delta', 'big2_hit.txt', 'Safeguard-Big2'],
        ['Alpha' . str_repeat('x', 450) . 'Beta' . str_repeat('y', 20000) . 'Gamma' . str_repeat('z', 9000), 'big2_miss.txt', ''],
        ['Alpha' . str_repeat('x', 300) . 'Beta' . str_repeat('y', 20000) . 'Gamma' . str_repeat('z', 9000) . 'Delta', 'big2_miss_short.txt', ''],
        ['Alpha' . str_repeat('x', 450) . 'Beta' . str_repeat('y', 100) . 'Gamma' . str_repeat('z', 9000) . 'Delta', 'big2_miss_short2.txt', ''],
        /** Exact boundaries of the repeat counts (11060 bytes are required for the first, 400 to 500 bytes for the bounded one). */
        ['Sentinel start ' . str_repeat('q', 11060) . ' sentinel end', 'big1_min.txt', 'Safeguard-Big1'],
        ['Sentinel start ' . str_repeat('q', 11059) . ' sentinel end', 'big1_under.txt', ''],
        ['Alpha' . str_repeat('x', 400) . 'Beta' . str_repeat('y', 18000) . 'Gamma' . str_repeat('z', 4400) . 'Delta', 'big2_min.txt', 'Safeguard-Big2'],
        ['Alpha' . str_repeat('x', 399) . 'Beta' . str_repeat('y', 18000) . 'Gamma' . str_repeat('z', 4400) . 'Delta', 'big2_under1.txt', ''],
        ['Alpha' . str_repeat('x', 500) . 'Beta' . str_repeat('y', 18000) . 'Gamma' . str_repeat('z', 4400) . 'Delta', 'big2_max.txt', 'Safeguard-Big2'],
        ['Alpha' . str_repeat('x', 501) . 'Beta' . str_repeat('y', 18000) . 'Gamma' . str_repeat('z', 4400) . 'Delta', 'big2_over1.txt', ''],
        ['Alpha' . str_repeat('x', 450) . 'Beta' . str_repeat('y', 17999) . 'Gamma' . str_repeat('z', 4400) . 'Delta', 'big2_under2.txt', ''],
        ['Alpha' . str_repeat('x', 450) . 'Beta' . str_repeat('y', 18000) . 'Gamma' . str_repeat('z', 4399) . 'Delta', 'big2_under3.txt', ''],
        ['abc offsettest1 abc', 'offset1.txt', 'Safeguard-Offset1'],
        ['abc offsettest2 abc', 'offset2.txt', 'Safeguard-Offset2'],
        ['abc offsettest3 abc', 'offset3.txt', 'Safeguard-Offset3'],
    ];
    foreach ($SafeguardChecks as [$Content, $Name, $Detection]) {
        $Result = $SafeguardScan($Name, $Content);
        if (($Detection === '') ? ($Result !== '' && strpos($Result, 'Safeguard-') !== false) : (strpos($Result, $Detection) === false)) {
            restore_error_handler();
            echo 'Signature safeguards didn\'t work as expected. (failed check: ' . $Name . ' => ' . $Result . ')' . PHP_EOL;
            exit(90);
        }
    }
    restore_error_handler();
    unlink($SafeguardDirectory . 'sigs' . DIRECTORY_SEPARATOR . 'phpmussel_regex.db');
    rmdir($SafeguardDirectory . 'sigs');
    @rmdir($SafeguardDirectory);
    if ($SafeguardErrors !== []) {
        echo 'Signatures containing unexpected data caused PHP errors: ' . implode('; ', array_unique($SafeguardErrors)) . PHP_EOL;
        exit(91);
    }
}

restore_error_handler();

echo 'All tests passed.' . PHP_EOL;
exit(0);
