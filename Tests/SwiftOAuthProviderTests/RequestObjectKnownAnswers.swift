import Foundation

/// Known answers made with the OpenSSL command line, not by this package or by SwiftSigning.
///
/// The ML-DSA-87 key is the one FIPS 204 derives from the seed `00 01 … 1f`; the signatures were
/// made with no context string, as RFC 9964 requires for JOSE, and OpenSSL verified each before
/// it was recorded. The P-384 key was generated for the purpose and deleted. No private key is
/// kept. `Tests/Fixtures/make-known-answers.sh` holds the commands.
enum RequestObjectKnownAnswers {
    /// The ML-DSA-87 public key, FIPS 204 encoding, in base64url.
    static let mldsaPublicKey =
        "l5K87C8kMGhqgvzPPC9f9mXncderQbkCWM-n6Q7JcSSnOzI7m6Iatk12fEM_WlIe_-GPhuRqGIlSxEZ-BItynn_E0RXn5I2hiW1f" +
        "4RmxDc3e9iyzB5VAdLQjNuUoNt5h2pQfjTfqaKyBBvq-GQcGea9gCFNxIPcHk7jqnMDm57e0yaXHQhxg8kRRuh6TPbGi7hbHlVny" +
        "Gz0bgwWFCqQq-7E_H01bn0g1-dh9_OsWLQ70p_3Ey6F0PNHIe7SWfaFsyHZLZWnfjuW9y__ppOBXSOb98iWvnk7rd3O2Lo-F-bVr" +
        "VIlFVRhE-9iYBqSsNpvtLSVhAPaIpq1eCnCYJtxESekeI8VQbmQjYe9aMTcS95vEsxhoYcqFpLqxfn-UPRuKMzqjrnzha0QNYBj5" +
        "4E2vVyXH8ak_rRpaJ7Z4lb0kmqkWhd4grzLIt-Jox_lod9DIUAETWk8KjxuCZPpuvlo0nYrsrRoWKZzPL9nHuFus4s7TqhJ2umHu" +
        "eO1-XKW2fN1FipNUAw5qu7q_VqCiMW_snbqDtR1C_TFn8eD5CFXVxmUJshAmXcHlTsRLQ7p8-a7xGLRNgJEs51FmpmUeEWzr5JIp" +
        "pwYsCZMfcavSKT929-_DIVupeAADfljkcL27tDwbBDnq95xU2TtEqsnv6fvhUYdM-ypky-4ozEwP53deXYcPHALlsuPFAEyZXyTJ" +
        "t3nLdTonfQ5x_UJetrwspWzhKdtR9wdA8x5jl2tQxzEul5fXjFsawkpfo0fMkW4Kg_XDtnXNMLgeP6ELk0ROBzl1cczpiyjaUduQ" +
        "VrxyjFsLEYHi-9OHtMeasaX-_s43Fnr3ct2tFOtMOYLaWlnQ6esXPsYxUJEXACejq172qhKcuFhXJ7k1iihQHXE6cvPx2zFxQob5" +
        "tkCAE68GBF11WS_At91Hxz7Zx1sR6dfGn3yt_DKAqQYsUnPEO-HDT4dEiGTOp7XJfW0y9ZvV8lOEZTu1xPqkW-qLiUAoQ-ZFtrkm" +
        "nivZiN2ssDMyj_sGBFD33wgAU-aWmyUeh17Owyz8WShA1pq2mnXgazecU12VJmsIL08JyTFiszsNn3MHpOqqUhBEN_7Wb47j6rvU" +
        "XWeyWoEz9JZGi1K6_9v62T7vGpgYteQuxyJ4ij2NNSn8d30rpXCAHfrgHsiDAoN8H7ngNVcnZF7hBGw_kV9q6C2tT7awNWpGUY_8" +
        "g0FVw7T-ba-mzIpcz1PHOghJ2NRPfc9ydU5w4bfftEe7TvSdGnGPYXG7ziAJUODOkmEGsVGj6HHVzklzG9ZlCpsMqXLaHF8TbUSC" +
        "DqY4PAjzs4TPIzjnicUT9hjMVpSm8M7hBFEeHtfF8joev9ig24QkVTJAFW2_YigxsMZD0cVRtvP3qY0puFwt4Fpl-mFe7hZJW9kH" +
        "N2chFbU-kcXZACjPPxqTlToVPeU7RAhOnM_2tzZpOSba7-uy13qlrWibkvMWhmad8W0XFcxY96LPty3RpR6S-CWZOnQCK-fp62BU" +
        "ZURXCU0Uko8gIV57IirFa1GtvsjYvbaYOXmn46IbRLXRUYypfQtRlfUe1qJDUMiXR-Ht6lG0SOPpFHBUzpJ4c8kNs5TYaIjgff8X" +
        "dZPW954VIwIgSusDviOGrz4kB4vQKLFon14UfJ9FLIzrAuxZzJ22OgNXbO6v6YI5AjiX2gI2YwpTwN5_Q1oZhpeS-rNue55jV2Dw" +
        "kGnmQy5wADWsKgKHn_8KHhvsUiBHGT2U613x79U-6hFEyniUCFL17JcnkEs2bt5PXi0zH61fwoLqLEfpIxQnccPddahzV0h975nl" +
        "8Y6dntYjwXXQKIjFH4LAeoDVRxazw8K9vi6fCpu6rr601Sk2h2QG9cAOjku9Cl7AV5fmIHxatsiPGmiEIb0FoRT0194qwkH6Dovt" +
        "_0f3Yt3L6qkQBPjTHoUJXIEFSZStOCbjRLqWBAgQ_Asq0d5Iz63gAsYuWkmgcxqzg0S8FjbfFr9gfVaFXlbWhAA8cY5LrZ5aCZl5" +
        "_N3uscSnd2zTejQXyw4YTinvm8DodHW6ZjvgngCrVi63wPcWX5aam0JBQZjM8b_yosjWiaQU7OdmKSdmVonpTblh667FYVy8GniV" +
        "xoUayWFDL_ERjUYH0y753HMtUTM75LTQ4w3ep4TsqL5H50G-nBljHcRwpS703BOk82M_1DTXh8Fwl3tBffWY4dDd5Qa7cdbwvBfs" +
        "cOOwPNwZZcs2mT9jOwRy5Q0JI6xsZv3x0-ZFnMEh8PX5TQnp289daQ4jIzg4oLrLfGONGyZQpDCM0XG2hVEm0dpnKm7YWo14wob7" +
        "VvSrPSFJdSgEXGMmLIpCry-YAsU7e7i-KOeP4LXORfu3oa8aOyio2Ut4kOPIguObyY6fCtdgJb8N0vACmOcUGiJrPXzuQU9gTR4L" +
        "pU0R1f5YvM6mrXetLowcqs8yRZAUt7kQAbHvqK0XKlI_uONltXcSG_n9iKLGDCHoIde2rLR6WpleQMrO1cIjuP5t5eGOnS5Yk67-" +
        "u3quf_GhRiYOLxEOk5UoIToAJaOOx5qryGGyXrxQmkZ0wTKqrLfgFG8U79Ec_K9Mqk93WnFs4yXgpDWk00nXILzxN0UK_EUEb8Gh" +
        "-DqdMpd3pwhOSq2ucSLOlwBZMFKOs8f38RKbNyiHo3EVWjuiAaJcvx3LZOfN7gksMUH7VVD-PQ3YLocOV4srRlAIGBE7j2Vpdzxn" +
        "c4W2mkK3fcunrP_ZX9RFLiOqodN-HaIVHqZY1Ao1lrJ6yfgSncbPBkN3JiS1n09GEjDfRxyiYIfDlC1cZoffYIKDWTWj-Hy3YrDD" +
        "sdDdpKZTOWW-8be4KS4lTAFNCQ_thXxEwYOcaUwKZOP62QoR9TRyK27hV08uFJ1V10TeSIcCTghRFDHAYnUOFsdKufMkLy2z_7Eq" +
        "jWEH-qIp1vY3OwfzbTkys72wTBndZOrdf5PDxWTDWKHIHc8cnDHlsGVo-XVEwX3BVpjFyziYOpr8Qng_qnc6UsnYJgaQvp4xVqpb" +
        "wVCd6j9pWHaVzW_xcrqD5qbYp9a767vNo2cnMZg_ibxYMdw3w_PFxW-sxpfzyyC9Xbrb1wLlSESsL2JpAf4Vnbk9_Udz2P5zViuE" +
        "bB_IVtGAJ2KEDrxy15iL3nXLynDTGdMs4MwCU7sq1FVyPuDH9HNs5uZmXFrKMqSBxTg5vCWRZ7AT0EIzle65qq7jIGFJp9VQ1n_F" +
        "_f5Kilw10lELZkN5q49yhVoq9Hq84qYyBI6vieXLSojevFOllRA6zOTxz_GKz_B6_h61cWqh5AtjE0w6OulXn6h_UVvgk8LSnbbW" +
        "tlyTZh4AY2tZJwTQk8xnFsI0LrGFPUjIXGOsiihURix7d-fjvR6sW8oo_6oAtdNJ-KVHrYdblqjCspEMkwEwmj-ROKVpMRH1WzwA" +
        "nKlHw538gtmOscqkqcvohfeG-oblW-BiIi-LqQqXQHMyazEhKuzgo0pg"

    /// A request object typed `oauth-authz-req+jwt`, whose `kid` is the derived key ID, signed with ML-DSA-87.
    static let mldsaRequest =
        "eyJhbGciOiJNTC1EU0EtODciLCJ0eXAiOiJvYXV0aC1hdXRoei1yZXErand0Iiwia2lkIjoibWxkc2E4Nzo1N2E4YmRiODY5OWM0" +
        "ZGIwMTE4MzAyMDA4NzRjMTBjMTM0NjczNzgzYmEwYTJiMTY2YmQzMmYxZTc4MDMyODE2MmI3YTg0ZTZkY2I0MzcwOWIxODUxZWZi" +
        "ZjlmZDM0ZWEifQ.eyJpc3MiOiJjbGllbnQtMSIsImF1ZCI6Imh0dHBzOi8vbWNwLmV4YW1wbGUuY29tIiwiY2xpZW50X2lkIjoiY" +
        "2xpZW50LTEiLCJyZWRpcmVjdF91cmkiOiJodHRwczovL2FwcC5leGFtcGxlLmNvbS9jYWxsYmFjayIsInNjb3BlIjoicmVhZCJ9." +
        "NvYpfyv2spaZRzhadNdAkyNKaN4EwGeLv0NEq2Hgl1ppzGO6wqKMu-wCngs2tzqGwhMR41jE_EkPJkTv4gIl5xtXoZFVnBqmA1fZ" +
        "sU6Q6KeynNnA2qKRjGMT_tnngvKWb-lhz3fn3idYOvV76Pa7N1-kO7dt1_ou5RM_woAdukyAp2VD5F5i3bBRegyVGJtNzlx01bEQ" +
        "Wr_V_p-JV_wmHytssMHuJxDd74a4P2VFrIWHqENl0Og10pWaRPy2bE6RDoqdBBIiCll3VQdxMm3kyWnBFOLE2dlrm9xbuTOULTSp" +
        "S1u0UBc9m6C1JoPxaZfoUcaymUg_YVAf5uNhK_oGsg9F-ueYmxfuap9kxo4vIkehIH9s32YMrv_ur9EeK6BrUdFDNYh7T1vRyy7i" +
        "EVBDySKEljubOHJSJZ3OCu2PALeVQ6vz_q7HSHd-InwP9hndPdJ86qjznCxgw-ipxUecrMPbo1q6OCZSYl2TgAvx7gxeROOELhvq" +
        "YuXfoqZ7WUUGtR05M-opRwVaJoq8sWEhb88L2q7znQQUc-vM7t-41lrW8sInWjxnfkhRZGpa5BE7cNymjHcT2uV7VLjte3avDCCM" +
        "oyv7pYOd63FvYuxa4H6sfSFPhHYaEyppMMSmVcOUmEoQJ2v7dIp9ZwjO-knBVg2XMDWRX1MlWg8MVuN_T-7nObc7Yt45swB4K6nM" +
        "XTNj8ahb7i_GFsyTtcmlfkH-sZBr-CG4R9Pg9iCqYpQp3wmvAku_pjUn43ETb1raUiHxEBMB7-HATCHTEc8Wwk86gLNA9drs6v57" +
        "nlqS6b243TfLGFZL5RbgFMwGWXCPoPE8FYOfLrnjRhFhrUb-mAr0u0YhSKrv8cnLv7RaLmki6NM59BxokjBb1S6ouMhZIA2ubuM6" +
        "ARLAdWabK8kWfea_hivpw-AQJwYwMO5J6iRUl5F8RY4IOER-1l4zp4pji-DQMDbnGObSBW5kVloLSOr3ZKZngbw_YXk7SqwrDILN" +
        "4XqX5aSydzA1lgbXjIMzjVStjyO8DR34SVlkurKJ1YRnFVy6QC379J9-IQImf_teuIjzb5iJnZzkmqv8rRUc3_LlxtUsXYDAbBSH" +
        "dPXxq-4XMF3XCf1EbpBIjP1bRn3cGsEbuWib2wedIl4VVEwJbCF1nfgCZyMx-BMqzdkwKfknk7c9J4O7SFwOePdZObrNWNMGsO2I" +
        "a6akdoo-DfxgXLlfh4IP1GtQfoifq6ScdxGD6gzlRK8Kt4OYa2o9Y8yrCwk1A4I0sh2ndRjioa_bSNna3aG7syexAYtii8gKT1ZS" +
        "uNIoI-y_GtyoCcGptD9lJcPWk6VNYQoazkRo3Gve1RE6yYw8k4x4ZE6NngTYGPcwsFJM4FPfuX8c77d4ezYELgIpdOqwa7hvAfQ9" +
        "O3EsBRixZRPCYzY4tHyCrJJrHTAXd2pPDM7kY6WkZ-Mt7haIesTNNOYl_sr95Vy0y1W7ri69n8RkaSWExbFogO7qFWNhhpwXLxbq" +
        "RB8lhnDCQVz-67mu2FT2I1W2tHvKC7FABiD5-fS-pXit75SxbR2LJKsZobuq573bFTOJn0HJ1NTlNMAuvQtvD5ykoW9oMyWrp4ps" +
        "UawN8cDkENN6ghYKncW_g_Hx-ufuKFMOtgZi1M2VzXpflAV-l91MCzfyYdOvH-l8roGgbWBHKigqePMQBKqkJ1iE6o2qv8LF7PGB" +
        "nGtuTLEQVoE7snl8KXpxbh-v711nriNItQGFi6mOyUj2haox2w0MDPHgZ2TOXhMI1fcsf2utzBh2oeeXgptiq5bAAr-VeLhyikvp" +
        "7pIdy2fziQTLPolk6cuvh8sfqAj5qAlSdMYVBIGXJx1SXZWlHRaCjr_o6WI6rxPaq1MUmdpNSVS15mJO_6MRQYvyt2BD2ZpMYD_n" +
        "Wv_NxK1gkj6Ngl7eckfkfpV4qdyeN1O0mZmN_NHN1rTJ6iusgouWl7r3lAx4i4bRNUAOALeObWFohvTYmk9jwL_ywe12UygkcLfP" +
        "SBUBN2e-vcS-HN1jE3aKwlkA-Gy3VomscrEF12e1EFxmsof_hT94Y-x7hvE2Oq6qQpHBCvnV5SdtA0Mow_GLaNKcuFvuxB-R3e_d" +
        "C8KVIjsBUfwZfyq7T981v0LbMd--VAdYpbdV9XyFQ4Jyh1Sbf4YBP0oa--CZBjmh_AtV7V3aKF5X6Ag_a-DFykC2MBR_t9iSI86t" +
        "GfBrC9BnpYzOMp1oND9C3VQam2lK4DiWPEX9iXYELRpOrS0hSfkSCM15AFYtws8MxXFXvse6B3tUBNYfnxmymMd91T5Yl-QLu8px" +
        "g9ihFo4Pnrq9f_qfQ_mBb6k7j4jWe_Y2JoTKQrUrzRycbmUt6Wn9sLvntEe3luspPiD5LsFXEqa_IoSbM3vA1ty6g8x6AlVXKlHK" +
        "YRucStm59RmsamOZPu6706PTrkhcunfqcKLBN2Le98BxwdE7JP9Xl2w1xSITleWGDMqZ4qClCS11mSjVi742rFlYpDY9g2xJ3i9u" +
        "I7Eu3NrGZ8xqUduIG41aUGGjd4d3gNk82LMbkjzGeLVCMDVedSnHq9dTiCn82a9Wn5Ttfs_ctmlUr_QgN60w5Pbn3_vmRuXkIDNi" +
        "cJMCekTxJFMQyFCWZXiGOOSHiS2JO36dX_TIKrqbDB4PXBE4QOq9jVxq3SisVeul1i82SbuRnaXnuxEnC8Vm5QHXVHI6cHkWf0La" +
        "5jj9lEXcaJnCjB5agUfMNsMqqM3e6okhO0ii9QBgMIvTt-evU1DvaoLkF5raSNUI1Nb0DhYosccddo0_rnTbcZDJ4H5IEDGCUiR_" +
        "lPxdAzMFobHSyoPY2dCe-cJ-ZV8FGQgZYzVSjaZh8ylFW5FYgxYbGZRnhJZdWz_vEVyEX4LE8AuPostTcujwLgqMxXUFb2shcrlP" +
        "wfUnA1KyTN6QjsxD_LSwVFADEeQXm_U4PrNDOxfjUgqUpXDZjpliNRZMnXsXwce9YsNrMPmZRc4NXiFDI-noROo4rPxPVTsRCR4w" +
        "dAu9JLJPVK616C_X7cAISz03mpakmYPpoMJwPKJG8XJVBGqmZ47gzCCGkADAMpTat0Dm6eO2bwwCD1woTJAhuuyt7vvRVwYTQE9u" +
        "vQfQDndkBn5O6zfsWUh09lj52Oa02smo1IsrVE8aOFvLwteM8vqvjEx0cR98NWfcDS7VcfSczXAjoX4KrRcuBO3Vp1yJstTZo1sn" +
        "tm3xqnPxR3-u4H4e454SYe07yqyRq9xJY82uxhOMvWsBfXNuZv3jQCOJchywTJjdfLGfTdfOpF2KZlm5peELRN4-uhJa8N43VSE2" +
        "n1uLUBHrTb7qO_dkukLrsnPacv91AmvDjk8YCX1msSyU71FHQEjPlc-XNvYPsQK_dDJqGyblhbG6NupKROrV8mVGvUJP7uTmMLav" +
        "oe7fveRKR1SyNEw5fTdWmsjVEgEIfiXzPZtaN6w8M5jLdERIcwyrR15qU9Lmd-igpSrb0JXP5lYRxvD9neg_KA1MzwCvhucSITHi" +
        "oNZzoD6vqD_yqGi_JtXp2H1ZSnMOZjO12pSTfiU13Lyds6oDyy6jpTAz9roPQBK5ve8bxc7f0EZ2iCBK7uTLgTtzwgr1oiwnLydV" +
        "7Jg-tetSZRtgqI2GBwfX8jtpJTb-UZiSaPSRZ7ss4fgjEhWqWJj_D2rtN8gPwxedGczA1LNTFRWyhLG40IvpbU-O53ISJdMZ8NYY" +
        "28yQdqwVFd29OL2gEPuelA-HzuY599nOKA3grjYrzoLtG7jF9f_AF-YEPS7mYZFSp8WGSNreiJhJT04dVi1U6oD_U9ZJzyCAlubz" +
        "WSE0F6yVl1a3ARHCG73x1QWSTNU_rhLr1_FtxmcEciPX_FAH0v7jhQp3aIb12UXcZcd7s5GeRjWZTVtYGwE3cQ-LqQwm87wTpDHJ" +
        "CdMh76E8KRcTDSh_XJPVLt2izp85u-23eb3roevGmXMl0mThAewIwtJNccnqg0ZH4uDRHcApJYZ23-RLmaBc9R8jCwb5K-pTXTzb" +
        "W_0QAwMOO93sKZu9BxOv0cB9b6MuZA3dvzbRyNQjgQWtj1mYXcAXFydehcCzRE9GfJBHgLblb8d7dZ5ccHIWHKMAh3fxbtp_ut55" +
        "kqVuTRALoCGrOfgtDCLsJWXrhd1yQu4PXqytqeKTaEyRgmICD1mG2LRrsN3v1jc_SJWyCXcbXABqy60qfN0en5jPduy8m-Sp67yy" +
        "TMJS_2M0hd_FLUT09j73YpWGnukU5tYq_5zYlSOHnb6yciJXB1RZeYP-iKsy5Cwsr7SPlp_cx-4FuIlOkgIMJKIpxqq8zIUzFNrD" +
        "oySDqHL9rHp4YZBIFw_AGLuoj8XXEa2I11I1as1HkLOyYhQbYoRj9LYhSEfo9VvDF03fNiEAdmRjV2fBxMCT1I4cC2vSyS4PW6X0" +
        "ZbXE5KRNzWh1WRpgZD_MLYLey4OfY9I3-8o4gxjxL5PJ_JzvOA_0mTvMjXmlL0I-bosQvWIp7ojkHso2IfZKP25K4EhAH7BdLsSR" +
        "-kl8YRbcUiPz2V6JqqZ3OOEuIICVEdl_RiKsw4M69-eCd5hS0tuyXGHOBa24wapUygEAHlCtUhitsKFpP6xQ_4KMYFysvxDR-L8O" +
        "D1ytSfG_zc6KTZZIxhrU7WrXobWV7Q7JOUKl_Pridn3g2D5Zp98o5ole1qumRVKwallycalXY4JrUn0BUxb7bTzocIKTPqO3PxrP" +
        "txAnPg2kmCNsOaJFFA21d6ElMcBFs0NmscPsWl_ME4kquEtCadqJDFw6KS5xPX3ILF_z77GoOvp6YKgkss9pY3xXl8JVzj8V1L-w" +
        "ZkZjh2ecUtR5IkH3PYGmeihXMsPZ097CR_PCjoDRXNEKaM82L0ij8s43djuMZhVFFPpz9hfXAY_t1pJNRl_2JUMhQuTXOag62GBA" +
        "RTHjQMGQWsPVUTpsnsHR5WVe6kSHBY1toVIpk5GLNuAuifGL3-xo4dpgT0ksD9h0OTX-9okkNCK2O-9t06OBA-cpp8Ui4RQgQ7Z6" +
        "RoduNd3g-MWy1y15NCEfr-4HCvHszPs2MM6wo5vg1RvyWUZe3Iy2Hdp_vWIVo7_28r0S-zgxWQzjvyLB1uWbH6SFoRLo2JaawiZJ" +
        "Pfn5xg_rbUckUCTY_fO4h4-VzWNsGu3-_IGPklAqBXVoKAEMjbalSA-5oNewjHwedPW4BzpkiotVEu_Bd6LukeU6GYAhoo1evnqv" +
        "JKKqI9IF-53niFQ7OuVR-nSRiRIB1Ego1QUjNEb3MIotg0hhe67g0_2eDfHA5isGorc-oKLrOI_ljnADf_MZmYo3Dx3cYkKyqYbA" +
        "lD6cKkdcUoKT6mHmwI65t6TnB07dGjI-1YJ3eeBci5VkU-hRMGiW1V3e48YdcdlraUdac4986An-kJw005DRvMWJ1i913tGYcr3w" +
        "xUnsJTnqTKeIoqJsN9U2tG3VQ127xnLs3Per1Mnd8TTqUNN4mLO9Eoe-ixpjE0VOYvku30VOSUnMxyGVRaRnYeZskvNNi9U4T2Y-" +
        "_Df6rM2BtqlvGlp0PdIHZwRQ9ia8ZWfkCO88CeOdFDed_sQO3yA3w1Vcz37QJQzcsgeHJ2eEXaSM4dwrmo7nlwHkKDBNMUFQhkkd" +
        "UOM_bQZZPhplkV31_fmqTADfKjL2QRhaMQzc4nrrrCf3Qz-KTw990t6Gtne9ffkqYA9Os2fwyw38vHqx5DdHKUHOCw_E0A4jnbHq" +
        "yOn7YwIhePZwtbdzF4Luk3yuzlbTd6BOPXwwzPIUREaa364OAWTzACuoBh2AaAKRLQM-D_UqtMFRlj4s4_qZzFCT_qst4_ZublyB" +
        "Pr7MhqOeZxulUHuhdr9OdkN5YSxAJY94E5h7u8tA-JeSvye9U57G0ajTIuR5VBPSLq326YWtGJJpFEZsdNp2EyLqVBR6YiHqj0e7" +
        "PceLmXRfiCF7q4Ede370Wd2CBQhPlXN8L5bf68OCI_-aq0Vda3wBAv8u9O3OkMzFVsMqMHtAoLDiT8-bdoYs73u7kUogMQxj1m9N" +
        "4UCXUSZ62DIF-azJ5Aq3fAKujabO17mIOxGxEFMYmKLIx54tg06NB51Wbu8BGSCL4TF0dpOXoLHWICUzS2V09B4lW2htgZSn7vQJ" +
        "EiRQboC18AUULzU9VbfQ_wQ1SGu7xtb2ACMuOmRpeHqHvNgAAAAAAAAAAAAFDRQeJi83Qg"

    /// A P-384 public key, X9.63 uncompressed, in hex.
    static let es384PublicKeyHex =
        "04eb6f47af507d250768f9045d84a7d1f40972debebc7099fcb30a12e7bf9de90dffcc7b1fa2c8856174c37ce1f41e882b80" +
        "fffe3a11de959cca15f7afe1434659c4efc06399ca1b05ca9ab0e6441d37fac901e6883a124679aebac71969b3593b"

    /// A request object typed `oauth-authz-req+jwt`, whose `kid` is the derived key ID, signed with ES384.
    static let es384Request =
        "eyJhbGciOiJFUzM4NCIsInR5cCI6Im9hdXRoLWF1dGh6LXJlcStqd3QiLCJraWQiOiJlczM4NDpmNmVjZDUyYTlhNTgwY2E4ODc1" +
        "YjkxZTY3OTcxMjlmNDJlNjNjNzA0MDc5YzEwYTFhMTE2MzRhNGQ2ZTliZWIxZmVmYzgxMDNjZjMxMTVmODNkMGYwMmJkZTg5NThm" +
        "MDkifQ.eyJpc3MiOiJjbGllbnQtMSIsImF1ZCI6Imh0dHBzOi8vbWNwLmV4YW1wbGUuY29tIiwiY2xpZW50X2lkIjoiY2xpZW50L" +
        "TEiLCJyZWRpcmVjdF91cmkiOiJodHRwczovL2FwcC5leGFtcGxlLmNvbS9jYWxsYmFjayIsInNjb3BlIjoicmVhZCJ9.fRoFzaCT" +
        "orf1sBA9MYcM15-ZxOmZXdrOqw_dPc3I7cVITD0XyiO3-ltnWp2NmA6UreB7WvfrHwugxMkOw3S1bNlvKnZC0X8dR0eks0TNzrSJ" +
        "_zov_9Yx1gMoSy760qA7"

    static let clientId = "client-1"
    static let issuer = "https://mcp.example.com"
}
