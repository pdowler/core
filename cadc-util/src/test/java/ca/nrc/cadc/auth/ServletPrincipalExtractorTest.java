/*
 ************************************************************************
 *******************  CANADIAN ASTRONOMY DATA CENTRE  *******************
 **************  CENTRE CANADIEN DE DONNÉES ASTRONOMIQUES  **************
 *
 *  (c) 2026.                            (c) 2026.
 *  Government of Canada                 Gouvernement du Canada
 *  National Research Council            Conseil national de recherches
 *  Ottawa, Canada, K1A 0R6              Ottawa, Canada, K1A 0R6
 *  All rights reserved                  Tous droits réservés
 *
 *  NRC disclaims any warranties,        Le CNRC dénie toute garantie
 *  expressed, implied, or               énoncée, implicite ou légale,
 *  statutory, of any kind with          de quelque nature que ce
 *  respect to the software,             soit, concernant le logiciel,
 *  including without limitation         y compris sans restriction
 *  any warranty of merchantability      toute garantie de valeur
 *  or fitness for a particular          marchande ou de pertinence
 *  purpose. NRC shall not be            pour un usage particulier.
 *  liable in any event for any          Le CNRC ne pourra en aucun cas
 *  damages, whether direct or           être tenu responsable de tout
 *  indirect, special or general,        dommage, direct ou indirect,
 *  consequential or incidental,         particulier ou général,
 *  arising from the use of the          accessoire ou fortuit, résultant
 *  software.  Neither the name          de l'utilisation du logiciel. Ni
 *  of the National Research             le nom du Conseil National de
 *  Council of Canada nor the            Recherches du Canada ni les noms
 *  names of its contributors may        de ses  participants ne peuvent
 *  be used to endorse or promote        être utilisés pour approuver ou
 *  products derived from this           promouvoir les produits dérivés
 *  software without specific prior      de ce logiciel sans autorisation
 *  written permission.                  préalable et particulière
 *                                       par écrit.
 *
 *  This file is part of the             Ce fichier fait partie du projet
 *  OpenCADC project.                    OpenCADC.
 *
 *  OpenCADC is free software:           OpenCADC est un logiciel libre ;
 *  you can redistribute it and/or       vous pouvez le redistribuer ou le
 *  modify it under the terms of         modifier suivant les termes de
 *  the GNU Affero General Public        la “GNU Affero General Public
 *  License as published by the          License” telle que publiée
 *  Free Software Foundation,            par la Free Software Foundation
 *  either version 3 of the              : soit la version 3 de cette
 *  License, or (at your option)         licence, soit (à votre gré)
 *  any later version.                   toute version ultérieure.
 *
 *  OpenCADC is distributed in the       OpenCADC est distribué
 *  hope that it will be useful,         dans l’espoir qu’il vous
 *  but WITHOUT ANY WARRANTY;            sera utile, mais SANS AUCUNE
 *  without even the implied             GARANTIE : sans même la garantie
 *  warranty of MERCHANTABILITY          implicite de COMMERCIALISABILITÉ
 *  or FITNESS FOR A PARTICULAR          ni d’ADÉQUATION À UN OBJECTIF
 *  PURPOSE.  See the GNU Affero         PARTICULIER. Consultez la Licence
 *  General Public License for           Générale Publique GNU Affero
 *  more details.                        pour plus de détails.
 *
 *  You should have received             Vous devriez avoir reçu une
 *  a copy of the GNU Affero             copie de la Licence Générale
 *  General Public License along         Publique GNU Affero avec
 *  with OpenCADC.  If not, see          OpenCADC ; si ce n’est
 *  <http://www.gnu.org/licenses/>.      pas le cas, consultez :
 *                                       <http://www.gnu.org/licenses/>.
 *
 *  $Revision: 5 $
 *
 ************************************************************************
 */

package ca.nrc.cadc.auth;

import ca.nrc.cadc.util.Log4jInit;
import ca.nrc.cadc.util.PropertiesReader;
import ca.nrc.cadc.util.RsaSignatureGenerator;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import java.io.File;
import java.util.Calendar;
import java.util.Collections;
import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import static org.easymock.EasyMock.createMock;
import static org.easymock.EasyMock.expect;
import static org.easymock.EasyMock.replay;
import org.junit.After;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import org.junit.Before;
import org.junit.Test;

public class ServletPrincipalExtractorTest
{    
    
    private static Logger log = Logger.getLogger(ServletPrincipalExtractorTest.class);
    
    static {
        Log4jInit.setLevel("ca.nrc.cadc.auth", Level.INFO);
    }
    
    File keysDir = new File("build/resources/test");
    File pubFile, privFile;
    
    @Before
    public void initKeys() throws Exception
    {
        pubFile = new File(keysDir, RsaSignatureGenerator.PUB_KEY_FILE_NAME);
        privFile = new File(keysDir, RsaSignatureGenerator.PRIV_KEY_FILE_NAME);
        int len = 1024;
        RsaSignatureGenerator.genKeyPair(pubFile, privFile, len);
    }
    
    @After
    public void cleanupKeys() throws Exception
    {
        pubFile.delete();
        privFile.delete();
    }
    
    @Test
    public void testCookie() throws Exception
    {
        try {
            System.setProperty(PropertiesReader.CONFIG_DIR_SYSTEM_PROPERTY, keysDir.getAbsolutePath());

            Calendar cal = Calendar.getInstance();
            cal.add(Calendar.HOUR, 2);
            SignedToken dt = new SignedToken(new HttpPrincipal("CADCtest"), null, cal.getTime(), null);
            String cookieValue = SignedToken.format(dt);
            CookiePrincipal principal = new CookiePrincipal(SSOCookieManager.DEFAULT_SSO_COOKIE_NAME, cookieValue);
            HttpServletRequest request = createMock(HttpServletRequest.class);
            Cookie cookie = createMock(Cookie.class);
            Cookie[] cookies = {cookie};

            expect(request.getAttribute(
                    ServletPrincipalExtractor.CERT_REQUEST_ATTRIBUTE)).andReturn(null);
            expect(request.getHeaders("Authorization")).andReturn(Collections.emptyEnumeration());
            expect(request.getCookies()).andReturn(cookies);
            expect(request.getRemoteUser()).andReturn(null).times(2);
            expect(request.getServerName()).andReturn("cookiedomain").once();
            expect(cookie.getName()).
                andReturn(SSOCookieManager.DEFAULT_SSO_COOKIE_NAME).anyTimes();
            expect(cookie.getValue()).andReturn(cookieValue).atLeastOnce();
            //expect(cookie.getDomain()).andReturn("cookiedomain").atLeastOnce();
            expect(request.getHeader(ServletPrincipalExtractor.CERT_HEADER_FIELD)).andReturn(null);
            replay(request);
            replay(cookie);
            ServletPrincipalExtractor ex = new ServletPrincipalExtractor(request);

            // Temporarily removing this so I can decide whether this needs to be
            // re-worked in the scope of making a getSSOCookieList function...
    //        assertEquals(cookieValue, ex.getSSOCookieCredential().getSsoCookieValue());
    //        assertEquals("cookiedomain", ex.getSSOCookieCredential().getDomain());
            assertTrue(ex.getPrincipals().iterator().next() instanceof CookiePrincipal);
            assertEquals(principal, ex.getPrincipals().iterator().next());

        }
        finally
        {
            System.setProperty(PropertiesReader.class.getName() + ".dir", "");
        }

    }
}
