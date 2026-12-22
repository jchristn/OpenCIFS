namespace OpenCIFS.Security.Tests.Shared
{
    /// <summary>
    /// Known-answer vectors for the SMB 3.1.1 security tests. Values named "blog" are quoted from the Microsoft Open
    /// Specifications blog post "SMB 3.1.1 Encryption in Windows 10" (Appendix A.1 AES-128-GCM and A.2 AES-128-CCM);
    /// the AES-256 and AES-GMAC values have no published Microsoft vector and were computed from the same inputs with
    /// pyca/cryptography, an implementation independent of OpenCIFS.
    /// </summary>
    internal static class SecurityTestVectors
    {
        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: gcm neg req.
        /// </summary>
        internal const string GcmNegReq =
            "FE534D4240000100000000000000010000000000000000000000000000000000FFFE0000000000000000000000000000" +
            "000000000000000000000000000000002400050001000000660000004F0D7FA009F5B246B2EF62551D7D7C0970000000" +
            "020000000202100200030203110300000100260000000000010020000100D1709D7196E1BD0B6EBF95213D7655343576" +
            "3514392649FD6F216ED8BF269CD800000200060000000000020002000100";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: gcm h1.
        /// </summary>
        internal const string GcmH1 =
            "550442DAF311412870AD9E58E602B0312D61328D6B1AC28F22AF46D6EA581F23A9BFABE0CC0411976BF3F9DA23D34333" +
            "52CB48CF00B8659BC1A3695E1B1A52A8";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: gcm neg resp.
        /// </summary>
        internal const string GcmNegResp =
            "FE534D4240000100000000000000010001000000000000000000000000000000FFFE0000000000000000000000000000" +
            "00000000000000000000000000000000410001001103020039CBCAF329714942BDCE5D60F09AB3FB2700000000008000" +
            "0000800000008000D1168E69CDAED00109094AB095AED00180004001C00100006082013C06062B0601050502A0820130" +
            "3082012CA01A3018060A2B06010401823702021E060A2B06010401823702020AA282010C048201084E45474F45585453" +
            "01000000000000006000000070000000807CC0FD06D6362D02DDE1CF343BFE29C16AA4EA4741FB0EF645DC5C5D3C3E6A" +
            "8DE5D0BAEF7A06DC070076174356EDA00000000000000000600000000100000000000000000000005C33530DEAF90D4D" +
            "B2EC4AE3786EC3084E45474F4558545303000000010000004000000098000000807CC0FD06D6362D02DDE1CF343BFE29" +
            "5C33530DEAF90D4DB2EC4AE3786EC30840000000580000003056A05430523027802530233121301F0603550403131854" +
            "6F6B656E205369676E696E67205075626C6963204B65793027802530233121301F06035504031318546F6B656E205369" +
            "676E696E67205075626C6963204B65790100260000000000010020000100B51C002C28941192737A08344B05CE90786E" +
            "EC146D99CDB60AE44E5A86127D270000020004000000000001000200";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: gcm h2.
        /// </summary>
        internal const string GcmH2 =
            "ABE4DA6E875F6FB05033AF04DCC38C92888B4E13D1EAB7AA05CADE142064974CB3EAB0782600549BA27207AA213B0D19" +
            "0B9950FA36D45BE32A888BFEE8389B74";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: gcm ss req1.
        /// </summary>
        internal const string GcmSsReq1 =
            "FE534D4240000100000000000100800000000000000000000100000000000000FFFE0000000000000000000000000000" +
            "0000000000000000000000000000000019000001010000000000000058004A000000000000000000604806062B060105" +
            "0502A03E303CA00E300C060A2B06010401823702020AA22A04284E544C4D5353500001000000978208E2000000000000" +
            "00000000000000000000060380250000000F";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: gcm h3.
        /// </summary>
        internal const string GcmH3 =
            "A5E8AB87E2ADB8FA5F4545D20F1FD2019D66CCD0F4DFD1F762F1DFC8DCB15B98D0BD1F1450F6A0AFC70F80B353C2D959" +
            "217681949CF22DF35F31257A281C6A80";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: gcm ss resp1.
        /// </summary>
        internal const string GcmSsResp1 =
            "FE534D4240000100160000C00100010001000000000000000100000000000000FFFE0000000000002500000000100000" +
            "00000000000000000000000000000000090000004800B300A181B03081ADA0030A0101A10C060A2B0601040182370202" +
            "0AA281970481944E544C4D53535000020000000C000C003800000015828AE25FC0CB7F886E93D6000000000000000050" +
            "005000440000000A0092270000000F53005500540033003100310002000C0053005500540033003100310001000C0053" +
            "005500540033003100310004000C0053005500540033003100310003000C005300550054003300310031000700080024" +
            "8D5C6CCDAED00100000000";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: gcm h4.
        /// </summary>
        internal const string GcmH4 =
            "9A095455244172898902B0FBDF5FEFAFD8435BB66A47EB55CB7542732A423F58B12B3ED698BEF3878D8A346FD9F5CC88" +
            "2DA37AAF2A939290E98B935FC72B3944";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: gcm ss req2.
        /// </summary>
        internal const string GcmSsReq2 =
            "FE534D4240000100000000000100800000000000000000000200000000000000FFFE0000000000002500000000100000" +
            "000000000000000000000000000000001900000101000000000000005800CF010000000000000000A18201CB308201C7" +
            "A0030A0101A28201AA048201A64E544C4D53535000030000001800180090000000EE00EE00A80000000C000C00580000" +
            "001A001A0064000000120012007E0000001000100096010000158288E2060380250000000FA5E34268EF143BE5816251" +
            "D02C564E9B530055005400330031003100610064006D0069006E006900730074007200610074006F0072004400520049" +
            "005600450052003300310031000000000000000000000000000000000000000000000000002C263DA5C2D54785E8EDA0" +
            "552472D3A30101000000000000248D5C6CCDAED001BEA7A53E2DC098EB0000000002000C005300550054003300310031" +
            "0001000C0053005500540033003100310004000C0053005500540033003100310003000C005300550054003300310031" +
            "0007000800248D5C6CCDAED00106000400020000000800300030000000000000000000000000300000B61FEFCAA857EA" +
            "57BF1EDCEBF8974B8E0EBA5A6DFD9D07A31D11B548F8C9D0CC0A00100000000000000000000000000000000000090016" +
            "0063006900660073002F00530055005400330031003100000000000000000000000000133FA6EA154880BB44576C6E24" +
            "90BDE7A31204100100000067890BD408F5680D00000000";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: gcm h5.
        /// </summary>
        internal const string GcmH5 =
            "B23F3CBFD69487D9832B79B1594A367CDD950909B774C3A4C412B4FCEA9EDDDBA7DB256BA2EA30E977F11F9B11324757" +
            "8E0E915C6D2A513B8F2FCA5707DC8770";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: gcm ss resp2.
        /// </summary>
        internal const string GcmSsResp2 =
            "FE534D4240000100000000000100800009000000000000000200000000000000FFFE0000000000002500000000100000" +
            "6B85A4519A0F3EEA35BA946DD3AFE6B80900000048001D00A11B3019A0030A0100A3120410010000003932A87523AB66" +
            "0100000000";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: gcm sk.
        /// </summary>
        internal const string GcmSk = "419FDDF34C1E001909D362AE7FB6AF79";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: gcm signkey.
        /// </summary>
        internal const string GcmSignkey = "8765949DFEAEE105CE9118B45BE988F0";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: gcm c2s.
        /// </summary>
        internal const string GcmC2s = "A2F5E80E5D59103034F32E52F698E5EC";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: gcm s2c.
        /// </summary>
        internal const string GcmS2c = "748C50868C90F302962A5C35F5F9A8BF";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: gcm app.
        /// </summary>
        internal const string GcmApp = "099D610789FBE82055B313601C3E8CC4";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: gcm write plain.
        /// </summary>
        internal const string GcmWritePlain =
            "FE534D4240000100000000000900010008000000000000000500000000000000FFFE0000010000002500000000100000" +
            "000000000000000000000000000000003100700017000000000000000000000006000000040000000100000004000000" +
            "00000000000000007000000000000000536D623320656E6372797074696F6E2074657374696E67";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: gcm write xform.
        /// </summary>
        internal const string GcmWriteXform =
            "FD534D42BD73D97D2BC9001BCAFAC0FDFF5FEEBCC7D6822D269CAF48904C664C00000000870000000000010025000000" +
            "001000006ECDD2A7AFC7B47763057A041B8FD4DAFFE990B70C9E09D36C084E02D14EF247F8BDE38ACF6256F8B1D3B56F" +
            "77FBDEB312FEA5E92CBCC1ED8FB2EBBFAA75E49A4A394BB44576545567C24D4C014D47C9FBDFDAFD2C4F9B72F8D25645" +
            "2620A299F48E29E53D6B61D1C13A19E91AF013F00D17E3ABC2FC3D36C8C1B6B93973253852DBD442E46EE8";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: gcm writeresp xform.
        /// </summary>
        internal const string GcmWriterespXform =
            "FD534D42ACBE1CB7ED343ADF1725EF144D90D4B0E06831DD2E8EB7B40000000000000000500000000000010025000000" +
            "0010000026BBBF949983A6C1C796559D0F2C510CB651D1F7B6AC8DED32A2A0B8F2D793A815C6F6B848D69767A215841A" +
            "42D400AE6DDB5F0B44173A014973321FDD7950DA6179159B82E03C9E18A050FF0EA1C967";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: gcm writeresp plain.
        /// </summary>
        internal const string GcmWriterespPlain =
            "FE534D4240000100000000000900010001000000000000000500000000000000FFFE0000010000002500000000100000" +
            "0000000000000000000000000000000011000000170000000000000000000000";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: gcm readresp xform.
        /// </summary>
        internal const string GcmReadrespXform =
            "FD534D427F714B3B9D8FA1198584E71C2BAA1CB6E16831DD2E8EB7B40000000000000000670000000000010025000000" +
            "00100000FECEDF4D03BB11A6CC5D8A53BE33D6D8701986342B4197D306E16F9CBB218E92F7F8281F51CE68BB85A20D87" +
            "DE90EBBF80538066D1C37513C0A58D70936D537B624F5500202A612B6CD30D448A82791A0B2E049ED512AFAEFB06E98A" +
            "B3D6F931D7D50DB2DBD36A";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: gcm readresp plain.
        /// </summary>
        internal const string GcmReadrespPlain =
            "FE534D4240000100000000000800010001000000000000000600000000000000FFFE0000010000002500000000100000" +
            "0000000000000000000000000000000011005000170000000000000000000000536D623320656E6372797074696F6E20" +
            "74657374696E67";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: ccm h5.
        /// </summary>
        internal const string CcmH5 =
            "DECF98A420718718F22090D3580FCC5E484BD310FA1268210C6E86335A8891E767F5BCD99FA5A7859D665AD07A73EA94" +
            "E1BCDB7CFA69A6962A28A244138340B1";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: ccm sk.
        /// </summary>
        internal const string CcmSk = "07B7F69C1E2581662DF6987E88F9E891";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: ccm signkey.
        /// </summary>
        internal const string CcmSignkey = "3DCC82C5795AE27F383242761078C59B";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: ccm c2s.
        /// </summary>
        internal const string CcmC2s = "DFAAA31AAE40A2485D47AC4DF09FDA1D";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: ccm s2c.
        /// </summary>
        internal const string CcmS2c = "95C544AEF6072680DA1CE49A68A97FA6";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: ccm app.
        /// </summary>
        internal const string CcmApp = "7A2F0F73EC2D530879B2913BBFCE242F";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: ccm ss resp2.
        /// </summary>
        internal const string CcmSsResp2 =
            "FE534D4240000100000000000100800009000000000000000200000000000000FFFE0000000000002100000000100000" +
            "3676196AEE8CA17E5D50A53642EF2BE40900000048001D00A11B3019A0030A0100A3120410010000000F57444342A271" +
            "7E00000000";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: ccm write plain.
        /// </summary>
        internal const string CcmWritePlain =
            "FE534D4240000100000000000900010008000000000000000500000000000000FFFE0000010000002100000000100000" +
            "000000000000000000000000000000003100700017000000000000000000000005000000040000000100000004000000" +
            "00000000000000007000000000000000536D623320656E6372797074696F6E2074657374696E67";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: ccm write xform.
        /// </summary>
        internal const string CcmWriteXform =
            "FD534D42E89551D666DAB8993488F5A97103116C9F6F1EAAD7E9F24AACD38F0000000000870000000000010021000000" +
            "0010000056A74778199A9D2B6E9C3A376FD88D27680694FED253A313BEB07381AE8689F973ACDB8D716E4477803BCE53" +
            "A92E1B81FA3E965AD9AF2C89C08CE66A344664453B8FC88118EDC9814CF58E92AA465E6EFB09958A9FDAD96FBD55B36A" +
            "710C30D5E7C64AD7B9449F9F17EDD024FE8BA79154F340A82740D1D5180C69B0A2DE6A4BA893BD55D3210E";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: ccm readresp xform.
        /// </summary>
        internal const string CcmReadrespXform =
            "FD534D42E241A13C7E1EE42ECF1FD69F3B8668C6DA6831DD2E8EB7B40000000000000000670000000000010021000000" +
            "0010000015D67234FC8358D7BA1BF037ABC8EFD41A0A8F9BB04B16DEB1E85606BD8C2770823FE6239A286CB3E3D5762A" +
            "BBD53FD8DE11ED491FE905E146A8FFCE09414AB741103D637E28B19C6BA759B399DCC21FAE24CF2A455A13B215FC2857" +
            "ABB513927F9F271D1C208B";

        /// <summary>
        /// blog: Microsoft Open Specifications blog "SMB 3.1.1 Encryption in Windows 10", Appendix A: ccm readresp plain.
        /// </summary>
        internal const string CcmReadrespPlain =
            "FE534D4240000100000000000800010001000000000000000600000000000000FFFE0000010000002100000000100000" +
            "0000000000000000000000000000000011005000170000000000000000000000536D623320656E6372797074696F6E20" +
            "74657374696E67";

        /// <summary>
        /// Reference value computed with an independent implementation (pyca/cryptography) from the blog inputs: aes256 s2c.
        /// </summary>
        internal const string Aes256S2c = "F8CAE3069FFCDC7662E2941207AF463614D520A1A204AAF6B9EAD136DE931111";

        /// <summary>
        /// Reference value computed with an independent implementation (pyca/cryptography) from the blog inputs: aes256 c2s.
        /// </summary>
        internal const string Aes256C2s = "CB61EB110446FBCAEB6A83BEEDB92779130B833A706E5B3495879D52195B90ED";

        /// <summary>
        /// Reference value computed with an independent implementation (pyca/cryptography) from the blog inputs: aes256gcm write xform.
        /// </summary>
        internal const string Aes256gcmWriteXform =
            "FD534D429F6FE4EDA2E577F44A64D52E45F005B7C7D6822D269CAF48904C664C00000000870000000000010025000000" +
            "0010000055FC21AF1162C23D4B696225659919122337750E70F8DAB6BFEC387CFA9BFA5872996BF1E2CA784CE1202238" +
            "30BC9D8067F0D168C4B211B34DA554321D2D623F8E8AE4785A002FD73353C44A6DE3217295B6CCF92530AF1B290EB4D7" +
            "096A95D74B9F2157FF1ADC40ABA0AFC27F1E348DE4743064CB7586FD408D0D6F3C3258AC60F35020D7E0FA";

        /// <summary>
        /// Reference value computed with an independent implementation (pyca/cryptography) from the blog inputs: aes256ccm write xform.
        /// </summary>
        internal const string Aes256ccmWriteXform =
            "FD534D42DAC81B39A4A9614DCD0A7BC266755A8A9F6F1EAAD7E9F24AACD38F0000000000870000000000010025000000" +
            "0010000059EF261192BBEA03E2F3FB914841C6D94938777037F348034087CE12660B8EED670E9693F0F2E5579A68ECC9" +
            "D398800A9717BE385CD2DF3F9A028C96A738975173947ED029A965003B2F3009006272F682AA35F5974F00DFD0FA6A05" +
            "2EA38ACD13A7A36886B02B28B5DF48CDAC4FEF3F2CDBFA53D36D71B878D4EFC25FA92E8025775982732E78";

        /// <summary>
        /// Reference value computed with an independent implementation (pyca/cryptography) from the blog inputs: gmac ssresp sig.
        /// </summary>
        internal const string GmacSsrespSig = "42FE89B1890DE0AADF2117AC042B355B";

        /// <summary>
        /// Reference value computed with an independent implementation (pyca/cryptography) from the blog inputs: gmac write sig.
        /// </summary>
        internal const string GmacWriteSig = "32E8C1C0D814298BB009899649850D92";
    }
}
