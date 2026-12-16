// Fichier généré par E:\RempartLab\ml\outils (gen_tables.py) à partir de pefile 2024.8.26 et thrember 0.1.0.
// Ne pas modifier à la main : ces tables doivent rester identiques à celles de l'outil des chercheurs (EMBER2024).
namespace Rempart.Core.Engine.Ml;

internal static class EmberTables
{
    private static string U(string masked) => masked.Replace("{~}", "", StringComparison.Ordinal);

    /// <summary>Type de machine (valeur de l'en-tête COFF) -> indice dans la liste de thrember (0 si inconnu).</summary>
    public static int MachineIndex(ushort machine) => machine switch
    {
        0x14C => 1,
        0x162 => 2,
        0x166 => 3,
        0x168 => 4,
        0x169 => 5,
        0x184 => 6,
        0x1A2 => 7,
        0x1A3 => 8,
        0x1A4 => 9,
        0x1A6 => 10,
        0x1A8 => 11,
        0x1C0 => 12,
        0x1C2 => 13,
        0x1C4 => 14,
        0x1D3 => 15,
        0x1F0 => 16,
        0x1F1 => 17,
        0x200 => 18,
        0x266 => 19,
        0x284 => 21,
        0x366 => 22,
        0x466 => 23,
        0x520 => 24,
        0xCEF => 25,
        0xEBC => 26,
        0x5032 => 27,
        0x5064 => 28,
        0x5128 => 29,
        0x6232 => 30,
        0x6264 => 31,
        0x8664 => 32,
        0x9041 => 33,
        0xAA64 => 34,
        0xC0EE => 35,
        _ => 0
    };

    /// <summary>Sous-système (en-tête optionnel) -> indice dans la liste de thrember (0 si inconnu).</summary>
    public static int SubsystemIndex(ushort subsystem) => subsystem switch
    {
        1 => 1,
        2 => 2,
        3 => 3,
        5 => 4,
        7 => 5,
        8 => 6,
        9 => 7,
        10 => 8,
        11 => 9,
        12 => 10,
        13 => 11,
        14 => 12,
        16 => 13,
        _ => 0
    };

    /// <summary>Drapeaux de section de pefile, dans son ordre, sans le préfixe IMAGE_SCN_ (doublons compris).</summary>
    public static readonly (string Name, uint Value)[] SectionFlags =
    [
        ("TYPE_REG", 0x0),
        ("TYPE_DSECT", 0x1),
        ("TYPE_NOLOAD", 0x2),
        ("TYPE_GROUP", 0x4),
        ("TYPE_NO_PAD", 0x8),
        ("TYPE_COPY", 0x10),
        ("CNT_CODE", 0x20),
        ("CNT_INITIALIZED_DATA", 0x40),
        ("CNT_UNINITIALIZED_DATA", 0x80),
        ("LNK_OTHER", 0x100),
        ("LNK_INFO", 0x200),
        ("LNK_OVER", 0x400),
        ("LNK_REMOVE", 0x800),
        ("LNK_COMDAT", 0x1000),
        ("MEM_PROTECTED", 0x4000),
        ("NO_DEFER_SPEC_EXC", 0x4000),
        ("GPREL", 0x8000),
        ("MEM_FARDATA", 0x8000),
        ("MEM_SYSHEAP", 0x10000),
        ("MEM_PURGEABLE", 0x20000),
        ("MEM_16BIT", 0x20000),
        ("MEM_LOCKED", 0x40000),
        ("MEM_PRELOAD", 0x80000),
        ("ALIGN_1BYTES", 0x100000),
        ("ALIGN_2BYTES", 0x200000),
        ("ALIGN_4BYTES", 0x300000),
        ("ALIGN_8BYTES", 0x400000),
        ("ALIGN_16BYTES", 0x500000),
        ("ALIGN_32BYTES", 0x600000),
        ("ALIGN_64BYTES", 0x700000),
        ("ALIGN_128BYTES", 0x800000),
        ("ALIGN_256BYTES", 0x900000),
        ("ALIGN_512BYTES", 0xA00000),
        ("ALIGN_1024BYTES", 0xB00000),
        ("ALIGN_2048BYTES", 0xC00000),
        ("ALIGN_4096BYTES", 0xD00000),
        ("ALIGN_8192BYTES", 0xE00000),
        ("ALIGN_MASK", 0xF00000),
        ("LNK_NRELOC_OVFL", 0x1000000),
        ("MEM_DISCARDABLE", 0x2000000),
        ("MEM_NOT_CACHED", 0x4000000),
        ("MEM_NOT_PAGED", 0x8000000),
        ("MEM_SHARED", 0x10000000),
        ("MEM_EXECUTE", 0x20000000),
        ("MEM_READ", 0x40000000),
        ("MEM_WRITE", 0x80000000),
    ];

    /// <summary>Tailles des champs de IMAGE_LOAD_CONFIG_DIRECTORY (32 bits), dans l'ordre de pefile.</summary>
    public static readonly int[] LoadConfig32 = [4, 4, 2, 2, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 2, 2, 4, 4, 4, 4, 4, 4, 4, 4, 4, 2, 2, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 2, 2, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4];

    /// <summary>Tailles des champs de IMAGE_LOAD_CONFIG_DIRECTORY64, dans l'ordre de pefile.</summary>
    public static readonly int[] LoadConfig64 = [4, 4, 2, 2, 4, 4, 4, 8, 8, 8, 8, 8, 8, 4, 2, 2, 8, 8, 8, 8, 8, 8, 8, 8, 4, 2, 2, 4, 4, 8, 8, 8, 8, 8, 8, 8, 8, 4, 2, 2, 8, 4, 4, 8, 8, 8, 8, 8, 8, 8, 8, 8];

    // Noms des fonctions importées par numéro (ordlookup de pefile) : « numéro=nom|… ».
    private static readonly Dictionary<string, string> OrdinalTables = new(StringComparer.Ordinal)
    {
        ["oleaut32.dll"] = "2=Sy{~}sAllocString|3=Sy{~}sReAllocString|4=Sy{~}sAllocStringLen|5=Sy{~}sReAllocStringLen|6=Sy{~}sFreeString|7=Sy{~}sStringLen|8=Va{~}riantInit|9=Va{~}riantClear|10=Va{~}riantCopy|11=Va{~}riantCopyInd|12=Va{~}riantChangeType|13=Va{~}riantTimeToDosDateTime|14=Do{~}sDateTimeToVariantTime|15=Sa{~}feArrayCreate|16=Sa{~}feArrayDestroy|17=Sa{~}feArrayGetDim|18=Sa{~}feArrayGetElemsize|19=Sa{~}feArrayGetUBound|20=Sa{~}feArrayGetLBound|21=Sa{~}feArrayLock|22=Sa{~}feArrayUnlock|23=Sa{~}feArrayAccessData|24=Sa{~}feArrayUnaccessData|25=Sa{~}feArrayGetElement|26=Sa{~}feArrayPutElement|27=Sa{~}feArrayCopy|28=Di{~}spGetParam|29=Di{~}spGetIDsOfNames|30=Di{~}spInvoke|31=Cr{~}eateDispTypeInfo|32=Cr{~}eateStdDispatch|33=Re{~}gisterActiveObject|34=Re{~}vokeActiveObject|35=Ge{~}tActiveObject|36=Sa{~}feArrayAllocDescriptor|37=Sa{~}feArrayAllocData|38=Sa{~}feArrayDestroyDescriptor|39=Sa{~}feArrayDestroyData|40=Sa{~}feArrayRedim|41=Sa{~}feArrayAllocDescriptorEx|42=Sa{~}feArrayCreateEx|43=Sa{~}feArrayCreateVectorEx|44=Sa{~}feArraySetRecordInfo|45=Sa{~}feArrayGetRecordInfo|46=Va{~}rParseNumFromStr|47=Va{~}rNumFromParseNum|48=Va{~}rI2FromUI1|49=Va{~}rI2FromI4|50=Va{~}rI2FromR4|51=Va{~}rI2FromR8|52=Va{~}rI2FromCy|53=Va{~}rI2FromDate|54=Va{~}rI2FromStr|55=Va{~}rI2FromDisp|56=Va{~}rI2FromBool|57=Sa{~}feArraySetIID|58=Va{~}rI4FromUI1|59=Va{~}rI4FromI2|60=Va{~}rI4FromR4|61=Va{~}rI4FromR8|62=Va{~}rI4FromCy|63=Va{~}rI4FromDate|64=Va{~}rI4FromStr|65=Va{~}rI4FromDisp|66=Va{~}rI4FromBool|67=Sa{~}feArrayGetIID|68=Va{~}rR4FromUI1|69=Va{~}rR4FromI2|70=Va{~}rR4FromI4|71=Va{~}rR4FromR8|72=Va{~}rR4FromCy|73=Va{~}rR4FromDate|74=Va{~}rR4FromStr|75=Va{~}rR4FromDisp|76=Va{~}rR4FromBool|77=Sa{~}feArrayGetVartype|78=Va{~}rR8FromUI1|79=Va{~}rR8FromI2|80=Va{~}rR8FromI4|81=Va{~}rR8FromR4|82=Va{~}rR8FromCy|83=Va{~}rR8FromDate|84=Va{~}rR8FromStr|85=Va{~}rR8FromDisp|86=Va{~}rR8FromBool|87=Va{~}rFormat|88=Va{~}rDateFromUI1|89=Va{~}rDateFromI2|90=Va{~}rDateFromI4|91=Va{~}rDateFromR4|92=Va{~}rDateFromR8|93=Va{~}rDateFromCy|94=Va{~}rDateFromStr|95=Va{~}rDateFromDisp|96=Va{~}rDateFromBool|97=Va{~}rFormatDateTime|98=Va{~}rCyFromUI1|99=Va{~}rCyFromI2|100=Va{~}rCyFromI4|101=Va{~}rCyFromR4|102=Va{~}rCyFromR8|103=Va{~}rCyFromDate|104=Va{~}rCyFromStr|105=Va{~}rCyFromDisp|106=Va{~}rCyFromBool|107=Va{~}rFormatNumber|108=Va{~}rBstrFromUI1|109=Va{~}rBstrFromI2|110=Va{~}rBstrFromI4|111=Va{~}rBstrFromR4|112=Va{~}rBstrFromR8|113=Va{~}rBstrFromCy|114=Va{~}rBstrFromDate|115=Va{~}rBstrFromDisp|116=Va{~}rBstrFromBool|117=Va{~}rFormatPercent|118=Va{~}rBoolFromUI1|119=Va{~}rBoolFromI2|120=Va{~}rBoolFromI4|121=Va{~}rBoolFromR4|122=Va{~}rBoolFromR8|123=Va{~}rBoolFromDate|124=Va{~}rBoolFromCy|125=Va{~}rBoolFromStr|126=Va{~}rBoolFromDisp|127=Va{~}rFormatCurrency|128=Va{~}rWeekdayName|129=Va{~}rMonthName|130=Va{~}rUI1FromI2|131=Va{~}rUI1FromI4|132=Va{~}rUI1FromR4|133=Va{~}rUI1FromR8|134=Va{~}rUI1FromCy|135=Va{~}rUI1FromDate|136=Va{~}rUI1FromStr|137=Va{~}rUI1FromDisp|138=Va{~}rUI1FromBool|139=Va{~}rFormatFromTokens|140=Va{~}rTokenizeFormatString|141=Va{~}rAdd|142=Va{~}rAnd|143=Va{~}rDiv|144=BS{~}TR_UserFree64|145=BS{~}TR_UserMarshal64|146=Di{~}spCallFunc|147=Va{~}riantChangeTypeEx|148=Sa{~}feArrayPtrOfIndex|149=Sy{~}sStringByteLen|150=Sy{~}sAllocStringByteLen|151=BS{~}TR_UserSize64|152=Va{~}rEqv|153=Va{~}rIdiv|154=Va{~}rImp|155=Va{~}rMod|156=Va{~}rMul|157=Va{~}rOr|158=Va{~}rPow|159=Va{~}rSub|160=Cr{~}eateTypeLib|161=Lo{~}adTypeLib|162=Lo{~}adRegTypeLib|163=Re{~}gisterTypeLib|164=Qu{~}eryPathOfRegTypeLib|165=LH{~}ashValOfNameSys|166=LH{~}ashValOfNameSysA|167=Va{~}rXor|168=Va{~}rAbs|169=Va{~}rFix|170=Oa{~}BuildVersion|171=Cl{~}earCustData|172=Va{~}rInt|173=Va{~}rNeg|174=Va{~}rNot|175=Va{~}rRound|176=Va{~}rCmp|177=Va{~}rDecAdd|178=Va{~}rDecDiv|179=Va{~}rDecMul|180=Cr{~}eateTypeLib2|181=Va{~}rDecSub|182=Va{~}rDecAbs|183=Lo{~}adTypeLibEx|184=Sy{~}stemTimeToVariantTime|185=Va{~}riantTimeToSystemTime|186=Un{~}RegisterTypeLib|187=Va{~}rDecFix|188=Va{~}rDecInt|189=Va{~}rDecNeg|190=Va{~}rDecFromUI1|191=Va{~}rDecFromI2|192=Va{~}rDecFromI4|193=Va{~}rDecFromR4|194=Va{~}rDecFromR8|195=Va{~}rDecFromDate|196=Va{~}rDecFromCy|197=Va{~}rDecFromStr|198=Va{~}rDecFromDisp|199=Va{~}rDecFromBool|200=Ge{~}tErrorInfo|201=Se{~}tErrorInfo|202=Cr{~}eateErrorInfo|203=Va{~}rDecRound|204=Va{~}rDecCmp|205=Va{~}rI2FromI1|206=Va{~}rI2FromUI2|207=Va{~}rI2FromUI4|208=Va{~}rI2FromDec|209=Va{~}rI4FromI1|210=Va{~}rI4FromUI2|211=Va{~}rI4FromUI4|212=Va{~}rI4FromDec|213=Va{~}rR4FromI1|214=Va{~}rR4FromUI2|215=Va{~}rR4FromUI4|216=Va{~}rR4FromDec|217=Va{~}rR8FromI1|218=Va{~}rR8FromUI2|219=Va{~}rR8FromUI4|220=Va{~}rR8FromDec|221=Va{~}rDateFromI1|222=Va{~}rDateFromUI2|223=Va{~}rDateFromUI4|224=Va{~}rDateFromDec|225=Va{~}rCyFromI1|226=Va{~}rCyFromUI2|227=Va{~}rCyFromUI4|228=Va{~}rCyFromDec|229=Va{~}rBstrFromI1|230=Va{~}rBstrFromUI2|231=Va{~}rBstrFromUI4|232=Va{~}rBstrFromDec|233=Va{~}rBoolFromI1|234=Va{~}rBoolFromUI2|235=Va{~}rBoolFromUI4|236=Va{~}rBoolFromDec|237=Va{~}rUI1FromI1|238=Va{~}rUI1FromUI2|239=Va{~}rUI1FromUI4|240=Va{~}rUI1FromDec|241=Va{~}rDecFromI1|242=Va{~}rDecFromUI2|243=Va{~}rDecFromUI4|244=Va{~}rI1FromUI1|245=Va{~}rI1FromI2|246=Va{~}rI1FromI4|247=Va{~}rI1FromR4|248=Va{~}rI1FromR8|249=Va{~}rI1FromDate|250=Va{~}rI1FromCy|251=Va{~}rI1FromStr|252=Va{~}rI1FromDisp|253=Va{~}rI1FromBool|254=Va{~}rI1FromUI2|255=Va{~}rI1FromUI4|256=Va{~}rI1FromDec|257=Va{~}rUI2FromUI1|258=Va{~}rUI2FromI2|259=Va{~}rUI2FromI4|260=Va{~}rUI2FromR4|261=Va{~}rUI2FromR8|262=Va{~}rUI2FromDate|263=Va{~}rUI2FromCy|264=Va{~}rUI2FromStr|265=Va{~}rUI2FromDisp|266=Va{~}rUI2FromBool|267=Va{~}rUI2FromI1|268=Va{~}rUI2FromUI4|269=Va{~}rUI2FromDec|270=Va{~}rUI4FromUI1|271=Va{~}rUI4FromI2|272=Va{~}rUI4FromI4|273=Va{~}rUI4FromR4|274=Va{~}rUI4FromR8|275=Va{~}rUI4FromDate|276=Va{~}rUI4FromCy|277=Va{~}rUI4FromStr|278=Va{~}rUI4FromDisp|279=Va{~}rUI4FromBool|280=Va{~}rUI4FromI1|281=Va{~}rUI4FromUI2|282=Va{~}rUI4FromDec|283=BS{~}TR_UserSize|284=BS{~}TR_UserMarshal|285=BS{~}TR_UserUnmarshal|286=BS{~}TR_UserFree|287=VA{~}RIANT_UserSize|288=VA{~}RIANT_UserMarshal|289=VA{~}RIANT_UserUnmarshal|290=VA{~}RIANT_UserFree|291=LP{~}SAFEARRAY_UserSize|292=LP{~}SAFEARRAY_UserMarshal|293=LP{~}SAFEARRAY_UserUnmarshal|294=LP{~}SAFEARRAY_UserFree|295=LP{~}SAFEARRAY_Size|296=LP{~}SAFEARRAY_Marshal|297=LP{~}SAFEARRAY_Unmarshal|298=Va{~}rDecCmpR8|299=Va{~}rCyAdd|300=BS{~}TR_UserUnmarshal64|301=Dl{~}lCanUnloadNow|302=Dl{~}lGetClassObject|303=Va{~}rCyMul|304=Va{~}rCyMulI4|305=Va{~}rCySub|306=Va{~}rCyAbs|307=Va{~}rCyFix|308=Va{~}rCyInt|309=Va{~}rCyNeg|310=Va{~}rCyRound|311=Va{~}rCyCmp|312=Va{~}rCyCmpR8|313=Va{~}rBstrCat|314=Va{~}rBstrCmp|315=Va{~}rR8Pow|316=Va{~}rR4CmpR8|317=Va{~}rR8Round|318=Va{~}rCat|319=Va{~}rDateFromUdateEx|320=Dl{~}lRegisterServer|321=Dl{~}lUnregisterServer|322=Ge{~}tRecordInfoFromGuids|323=Ge{~}tRecordInfoFromTypeInfo|324=LP{~}SAFEARRAY_UserFree64|325=Se{~}tVarConversionLocaleSetting|326=Ge{~}tVarConversionLocaleSetting|327=Se{~}tOaNoCache|328=LP{~}SAFEARRAY_UserMarshal64|329=Va{~}rCyMulI8|330=Va{~}rDateFromUdate|331=Va{~}rUdateFromDate|332=Ge{~}tAltMonthNames|333=Va{~}rI8FromUI1|334=Va{~}rI8FromI2|335=Va{~}rI8FromR4|336=Va{~}rI8FromR8|337=Va{~}rI8FromCy|338=Va{~}rI8FromDate|339=Va{~}rI8FromStr|340=Va{~}rI8FromDisp|341=Va{~}rI8FromBool|342=Va{~}rI8FromI1|343=Va{~}rI8FromUI2|344=Va{~}rI8FromUI4|345=Va{~}rI8FromDec|346=Va{~}rI2FromI8|347=Va{~}rI2FromUI8|348=Va{~}rI4FromI8|349=Va{~}rI4FromUI8|350=LP{~}SAFEARRAY_UserSize64|351=LP{~}SAFEARRAY_UserUnmarshal64|352=OA{~}CreateTypeLib2|353=Sa{~}feArrayAddRef|354=Sa{~}feArrayReleaseData|355=Sa{~}feArrayReleaseDescriptor|356=Sy{~}sAddRefString|357=Sy{~}sReleaseString|358=VA{~}RIANT_UserFree64|359=VA{~}RIANT_UserMarshal64|360=Va{~}rR4FromI8|361=Va{~}rR4FromUI8|362=Va{~}rR8FromI8|363=Va{~}rR8FromUI8|364=Va{~}rDateFromI8|365=Va{~}rDateFromUI8|366=Va{~}rCyFromI8|367=Va{~}rCyFromUI8|368=Va{~}rBstrFromI8|369=Va{~}rBstrFromUI8|370=Va{~}rBoolFromI8|371=Va{~}rBoolFromUI8|372=Va{~}rUI1FromI8|373=Va{~}rUI1FromUI8|374=Va{~}rDecFromI8|375=Va{~}rDecFromUI8|376=Va{~}rI1FromI8|377=Va{~}rI1FromUI8|378=Va{~}rUI2FromI8|379=Va{~}rUI2FromUI8|380=VA{~}RIANT_UserSize64|381=VA{~}RIANT_UserUnmarshal64|401=Ol{~}eLoadPictureEx|402=Ol{~}eLoadPictureFileEx|411=Sa{~}feArrayCreateVector|412=Sa{~}feArrayCopyData|413=Ve{~}ctorFromBstr|414=Bs{~}trFromVector|415=Ol{~}eIconToCursor|416=Ol{~}eCreatePropertyFrameIndirect|417=Ol{~}eCreatePropertyFrame|418=Ol{~}eLoadPicture|419=Ol{~}eCreatePictureIndirect|420=Ol{~}eCreateFontIndirect|421=Ol{~}eTranslateColor|422=Ol{~}eLoadPictureFile|423=Ol{~}eSavePictureFile|424=Ol{~}eLoadPicturePath|425=Va{~}rUI4FromI8|426=Va{~}rUI4FromUI8|427=Va{~}rI8FromUI8|428=Va{~}rUI8FromI8|429=Va{~}rUI8FromUI1|430=Va{~}rUI8FromI2|431=Va{~}rUI8FromR4|432=Va{~}rUI8FromR8|433=Va{~}rUI8FromCy|434=Va{~}rUI8FromDate|435=Va{~}rUI8FromStr|436=Va{~}rUI8FromDisp|437=Va{~}rUI8FromBool|438=Va{~}rUI8FromI1|439=Va{~}rUI8FromUI2|440=Va{~}rUI8FromUI4|441=Va{~}rUI8FromDec|442=Re{~}gisterTypeLibForUser|443=Un{~}RegisterTypeLibForUser|444=Oa{~}EnablePerUserTLibRegistration|445=HW{~}ND_UserFree|446=HW{~}ND_UserMarshal|447=HW{~}ND_UserSize|448=HW{~}ND_UserUnmarshal|449=HW{~}ND_UserFree64|450=HW{~}ND_UserMarshal64|451=HW{~}ND_UserSize64|452=HW{~}ND_UserUnmarshal64|500=OA{~}Cleanup",
        ["ws2_32.dll"] = "1=ac{~}cept|2=bi{~}nd|3=cl{~}osesocket|4=co{~}nnect|5=ge{~}tpeername|6=ge{~}tsockname|7=ge{~}tsockopt|8=ht{~}onl|9=ht{~}ons|10=io{~}ctlsocket|11=in{~}et_addr|12=in{~}et_ntoa|13=li{~}sten|14=nt{~}ohl|15=nt{~}ohs|16=re{~}cv|17=re{~}cvfrom|18=se{~}lect|19=se{~}nd|20=se{~}ndto|21=se{~}tsockopt|22=sh{~}utdown|23=so{~}cket|24=WS{~}ApSetPostRoutine|25=Fr{~}eeAddrInfoEx|26=Fr{~}eeAddrInfoExW|27=Fr{~}eeAddrInfoW|28=Ge{~}tAddrInfoExA|29=Ge{~}tAddrInfoExCancel|30=Ge{~}tAddrInfoExOverlappedResult|31=Ge{~}tAddrInfoExW|32=Ge{~}tAddrInfoW|33=Ge{~}tHostNameW|34=Ge{~}tNameInfoW|35=In{~}etNtopW|36=In{~}etPtonW|37=Pr{~}ocessSocketNotifications|38=Se{~}tAddrInfoExA|39=Se{~}tAddrInfoExW|40=WP{~}UCompleteOverlappedRequest|41=WP{~}UGetProviderPathEx|42=WS{~}AAccept|43=WS{~}AAddressToStringA|44=WS{~}AAddressToStringW|45=WS{~}AAdvertiseProvider|46=WS{~}ACloseEvent|47=WS{~}AConnect|48=WS{~}AConnectByList|49=WS{~}AConnectByNameA|50=WS{~}AConnectByNameW|51=ge{~}thostbyaddr|52=ge{~}thostbyname|53=ge{~}tprotobyname|54=ge{~}tprotobynumber|55=ge{~}tservbyname|56=ge{~}tservbyport|57=ge{~}thostname|58=WS{~}ACreateEvent|59=WS{~}ADuplicateSocketA|60=WS{~}ADuplicateSocketW|61=WS{~}AEnumNameSpaceProvidersA|62=WS{~}AEnumNameSpaceProvidersExA|63=WS{~}AEnumNameSpaceProvidersExW|64=WS{~}AEnumNameSpaceProvidersW|65=WS{~}AEnumNetworkEvents|66=WS{~}AEnumProtocolsA|67=WS{~}AEnumProtocolsW|68=WS{~}AEventSelect|69=WS{~}AGetOverlappedResult|70=WS{~}AGetQOSByName|71=WS{~}AGetServiceClassInfoA|72=WS{~}AGetServiceClassInfoW|73=WS{~}AGetServiceClassNameByClassIdA|74=WS{~}AGetServiceClassNameByClassIdW|75=WS{~}AHtonl|76=WS{~}AHtons|77=WS{~}AInstallServiceClassA|78=WS{~}AInstallServiceClassW|79=WS{~}AIoctl|80=WS{~}AJoinLeaf|81=WS{~}ALookupServiceBeginA|82=WS{~}ALookupServiceBeginW|83=WS{~}ALookupServiceEnd|84=WS{~}ALookupServiceNextA|85=WS{~}ALookupServiceNextW|86=WS{~}ANSPIoctl|87=WS{~}ANtohl|88=WS{~}ANtohs|89=WS{~}APoll|90=WS{~}AProviderCompleteAsyncCall|91=WS{~}AProviderConfigChange|92=WS{~}ARecv|93=WS{~}ARecvDisconnect|94=WS{~}ARecvFrom|95=WS{~}ARemoveServiceClass|96=WS{~}AResetEvent|97=WS{~}ASend|98=WS{~}ASendDisconnect|99=WS{~}ASendMsg|100=WS{~}ASendTo|101=WS{~}AAsyncSelect|102=WS{~}AAsyncGetHostByAddr|103=WS{~}AAsyncGetHostByName|104=WS{~}AAsyncGetProtoByNumber|105=WS{~}AAsyncGetProtoByName|106=WS{~}AAsyncGetServByPort|107=WS{~}AAsyncGetServByName|108=WS{~}ACancelAsyncRequest|109=WS{~}ASetBlockingHook|110=WS{~}AUnhookBlockingHook|111=WS{~}AGetLastError|112=WS{~}ASetLastError|113=WS{~}ACancelBlockingCall|114=WS{~}AIsBlocking|115=WS{~}AStartup|116=WS{~}ACleanup|117=WS{~}ASetEvent|118=WS{~}ASetServiceA|119=WS{~}ASetServiceW|120=WS{~}ASocketA|121=WS{~}ASocketW|122=WS{~}AStringToAddressA|123=WS{~}AStringToAddressW|124=WS{~}AUnadvertiseProvider|125=WS{~}AWaitForMultipleEvents|126=WS{~}CDeinstallProvider|127=WS{~}CDeinstallProvider32|128=WS{~}CDeinstallProviderEx|129=WS{~}CEnableNSProvider|130=WS{~}CEnableNSProvider32|131=WS{~}CEnumNameSpaceProviders32|132=WS{~}CEnumNameSpaceProvidersEx32|133=WS{~}CEnumProtocols|134=WS{~}CEnumProtocols32|135=WS{~}CEnumProtocolsEx|136=WS{~}CGetApplicationCategory|137=WS{~}CGetApplicationCategoryEx|138=WS{~}CGetProviderInfo|139=WS{~}CGetProviderInfo32|140=WS{~}CGetProviderPath|141=WS{~}CGetProviderPath32|142=WS{~}CInstallNameSpace|143=WS{~}CInstallNameSpace32|144=WS{~}CInstallNameSpaceEx|145=WS{~}CInstallNameSpaceEx2|146=WS{~}CInstallNameSpaceEx32|147=WS{~}CInstallProvider|148=WS{~}CInstallProvider64_32|149=WS{~}CInstallProviderAndChains64_32|150=WS{~}CInstallProviderEx|151=__{~}WSAFDIsSet|152=WS{~}CSetApplicationCategory|153=WS{~}CSetApplicationCategoryEx|154=WS{~}CSetProviderInfo|155=WS{~}CSetProviderInfo32|156=WS{~}CUnInstallNameSpace|157=WS{~}CUnInstallNameSpace32|158=WS{~}CUnInstallNameSpaceEx2|159=WS{~}CUpdateProvider|160=WS{~}CUpdateProvider32|161=WS{~}CUpdateProviderEx|162=WS{~}CWriteNameSpaceOrder|163=WS{~}CWriteNameSpaceOrder32|164=WS{~}CWriteProviderOrder|165=WS{~}CWriteProviderOrder32|166=WS{~}CWriteProviderOrderEx|167=Wa{~}hCloseApcHelper|168=Wa{~}hCloseHandleHelper|169=Wa{~}hCloseNotificationHandleHelper|170=Wa{~}hCloseSocketHandle|171=Wa{~}hCloseThread|172=Wa{~}hCompleteRequest|173=Wa{~}hCreateHandleContextTable|174=Wa{~}hCreateNotificationHandle|175=Wa{~}hCreateSocketHandle|176=Wa{~}hDestroyHandleContextTable|177=Wa{~}hDisableNonIFSHandleSupport|178=Wa{~}hEnableNonIFSHandleSupport|179=Wa{~}hEnumerateHandleContexts|180=Wa{~}hInsertHandleContext|181=Wa{~}hNotifyAllProcesses|182=Wa{~}hOpenApcHelper|183=Wa{~}hOpenCurrentThread|184=Wa{~}hOpenHandleHelper|185=Wa{~}hOpenNotificationHandleHelper|186=Wa{~}hQueueUserApc|187=Wa{~}hReferenceContextByHandle|188=Wa{~}hRemoveHandleContext|189=Wa{~}hWaitForNotification|190=Wa{~}hWriteLSPEvent|191=fr{~}eeaddrinfo|192=ge{~}taddrinfo|193=ge{~}tnameinfo|194=in{~}et_ntop|195=in{~}et_pton|500=WEP",
        ["wsock32.dll"] = "1=ac{~}cept|2=bi{~}nd|3=cl{~}osesocket|4=co{~}nnect|5=ge{~}tpeername|6=ge{~}tsockname|7=ge{~}tsockopt|8=ht{~}onl|9=ht{~}ons|10=in{~}et_addr|11=in{~}et_ntoa|12=io{~}ctlsocket|13=li{~}sten|14=nt{~}ohl|15=nt{~}ohs|16=re{~}cv|17=re{~}cvfrom|18=se{~}lect|19=se{~}nd|20=se{~}ndto|21=se{~}tsockopt|22=sh{~}utdown|23=so{~}cket|24=Mi{~}grateWinsockConfiguration|51=ge{~}thostbyaddr|52=ge{~}thostbyname|53=ge{~}tprotobyname|54=ge{~}tprotobynumber|55=ge{~}tservbyname|56=ge{~}tservbyport|57=ge{~}thostname|101=WS{~}AAsyncSelect|102=WS{~}AAsyncGetHostByAddr|103=WS{~}AAsyncGetHostByName|104=WS{~}AAsyncGetProtoByNumber|105=WS{~}AAsyncGetProtoByName|106=WS{~}AAsyncGetServByPort|107=WS{~}AAsyncGetServByName|108=WS{~}ACancelAsyncRequest|109=WS{~}ASetBlockingHook|110=WS{~}AUnhookBlockingHook|111=WS{~}AGetLastError|112=WS{~}ASetLastError|113=WS{~}ACancelBlockingCall|114=WS{~}AIsBlocking|115=WS{~}AStartup|116=WS{~}ACleanup|151=__{~}WSAFDIsSet|500=WEP|1000=WS{~}ApSetPostRoutine|1100=in{~}et_network|1101=ge{~}tnetbyname|1102=rc{~}md|1103=re{~}xec|1104=rr{~}esvport|1105=se{~}thostname|1106=dn{~}_expand|1107=WS{~}ARecvEx|1108=s_{~}perror|1109=Ge{~}tAddressByNameA|1110=Ge{~}tAddressByNameW|1111=En{~}umProtocolsA|1112=En{~}umProtocolsW|1113=Ge{~}tTypeByNameA|1114=Ge{~}tTypeByNameW|1115=Ge{~}tNameByTypeA|1116=Ge{~}tNameByTypeW|1117=Se{~}tServiceA|1118=Se{~}tServiceW|1119=Ge{~}tServiceA|1120=Ge{~}tServiceW|1130=NP{~}LoadNameSpaces|1140=Tr{~}ansmitFile|1141=Ac{~}ceptEx|1142=Ge{~}tAcceptExSockaddrs",
    };

    private static readonly Dictionary<string, Dictionary<int, string>> Ordinals = BuildOrdinals();

    private static Dictionary<string, Dictionary<int, string>> BuildOrdinals()
    {
        var result = new Dictionary<string, Dictionary<int, string>>(StringComparer.Ordinal);
        foreach ((string lib, string packed) in OrdinalTables)
        {
            var table = new Dictionary<int, string>();
            foreach (string item in U(packed).Split('|'))
            {
                int eq = item.IndexOf('=');
                table[int.Parse(item.AsSpan(0, eq), System.Globalization.CultureInfo.InvariantCulture)] = item[(eq + 1)..];
            }

            result[lib] = table;
        }

        return result;
    }

    /// <summary>pefile ordlookup.ordLookup(dll.lower(), ordinal) : null si la bibliothèque n'est pas connue.</summary>
    public static string? OrdinalName(string dllLower, int ordinal) =>
        Ordinals.TryGetValue(dllLower, out var table) ? (table.TryGetValue(ordinal, out string? name) ? name : "ord" + ordinal.ToString(System.Globalization.CultureInfo.InvariantCulture)) : null;
}
